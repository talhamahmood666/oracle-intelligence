import { NextResponse } from 'next/server';
import { isRateLimited, getClientIp } from '@/lib/ssrf-guard';

export const dynamic = 'force-dynamic';
export const maxDuration = 30;

/**
 * ORACLE — Entity Intelligence Layer (self-contained)
 * Real keyless OSINT enrichment. Returns { nodes, links } graph.
 *  - aircraft: hexdb.io (ICAO24/registration -> operator, type, owner)
 *  - ip:       ip-api.com (geo, ASN, ISP, org)
 *  - country:  restcountries.com (capital, region, population, borders)
 *  - vessel/company/person: minimal root node (no keyless source)
 */

const ALLOWED_TYPES = new Set(['aircraft', 'vessel', 'company', 'person', 'ip', 'country']);

type Node = { id: string; label: string; type: string; properties?: Record<string, any> };
type Link = { source: string; target: string; label: string };

const nid = (type: string, id: string) => `${type}:${id}`;

// MMSI Maritime Identification Digits (first 3) -> country. Partial table; common flags.
const MMSI_MID: Record<string, string> = {
  '201':'Albania','205':'Belgium','209':'Cyprus','210':'Cyprus','211':'Germany','219':'Denmark','220':'Denmark',
  '224':'Spain','227':'France','228':'France','230':'Finland','232':'United Kingdom','233':'United Kingdom',
  '235':'United Kingdom','236':'Gibraltar','237':'Greece','239':'Greece','240':'Greece','241':'Greece',
  '244':'Netherlands','245':'Netherlands','247':'Italy','248':'Malta','249':'Malta','256':'Malta',
  '257':'Norway','258':'Norway','259':'Norway','266':'Sweden','269':'Switzerland','271':'Turkey','272':'Ukraine',
  '273':'Russia','304':'Antigua and Barbuda','305':'Antigua and Barbuda','309':'Bahamas','311':'Bahamas',
  '341':'Saint Kitts and Nevis','351':'Panama','352':'Panama','353':'Panama','354':'Panama','355':'Panama',
  '356':'Panama','357':'Panama','370':'Panama','371':'Panama','372':'Panama','373':'Panama',
  '374':'Panama','412':'China','413':'China','414':'China','416':'Taiwan','431':'Japan','432':'Japan',
  '440':'South Korea','441':'South Korea','477':'Hong Kong','525':'Indonesia','533':'Malaysia',
  '563':'Singapore','564':'Singapore','565':'Singapore','566':'Singapore','538':'Marshall Islands',
  '636':'Liberia','637':'Liberia','657':'Nigeria','710':'Brazil','725':'Chile','338':'United States',
  '366':'United States','367':'United States','368':'United States','369':'United States','316':'Canada',
  '503':'Australia','512':'New Zealand','419':'India','405':'Bangladesh','422':'Iran','428':'Israel',
  '470':'United Arab Emirates','403':'Saudi Arabia','508':'Brunei','574':'Vietnam','567':'Thailand',
};


async function jget(url: string, ms = 8000): Promise<any | null> {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(ms), headers: { 'User-Agent': 'oracle-intel' } });
    if (!r.ok) return null;
    return await r.json();
  } catch {
    return null;
  }
}

async function enrichAircraft(id: string, sp: URLSearchParams) {
  const nodes: Node[] = [];
  const links: Link[] = [];
  const icao24 = (sp.get('icao24') || '').toLowerCase().trim();
  const reg = sp.get('registration') || id;
  const root: Node = { id: nid('aircraft', id), label: reg || id, type: 'aircraft', properties: {} };
  nodes.push(root);

  // hexdb.io: lookup by ICAO24 hex (preferred) — keyless
  let info: any = null;
  if (icao24) info = await jget(`https://hexdb.io/api/v1/aircraft/${icao24}`);
  if (info) {
    root.properties = {
      registration: info.Registration || reg,
      type: info.Type || sp.get('model') || 'Unknown',
      manufacturer: info.Manufacturer || 'Unknown',
      icao_type: info.ICAOTypeCode || '',
      mode_s: info.ModeS || icao24,
    };
    const op = (info.RegisteredOwners || '').trim();
    if (op && op !== 'Private') {
      const opId = nid('company', op);
      nodes.push({ id: opId, label: op, type: 'company', properties: { role: 'Registered Operator' } });
      links.push({ source: root.id, target: opId, label: 'operated by' });
    }
  } else {
    root.properties = { registration: reg, model: sp.get('model') || 'Unknown', mode_s: icao24 || 'n/a', note: 'No hexdb record' };
  }
  return { nodes, links };
}

async function enrichIp(id: string) {
  const nodes: Node[] = [];
  const links: Link[] = [];
  const root: Node = { id: nid('ip', id), label: id, type: 'ip', properties: {} };
  nodes.push(root);

  // ip-api.com keyless: 45 req/min
  const d = await jget(`http://ip-api.com/json/${encodeURIComponent(id)}?fields=status,country,countryCode,regionName,city,isp,org,as,asname,query`);
  if (d && d.status === 'success') {
    root.properties = { city: d.city, region: d.regionName, isp: d.isp, asn: d.as, org: d.org || d.asname };
    if (d.country) {
      const cId = nid('country', d.countryCode || d.country);
      nodes.push({ id: cId, label: d.country, type: 'country', properties: { code: d.countryCode } });
      links.push({ source: root.id, target: cId, label: 'geolocated in' });
    }
    if (d.org || d.asname) {
      const org = d.org || d.asname;
      const oId = nid('company', org);
      nodes.push({ id: oId, label: org, type: 'company', properties: { asn: d.as, role: 'Network Operator' } });
      links.push({ source: root.id, target: oId, label: 'announced by' });
    }
  } else {
    root.properties = { note: 'No geolocation data' };
  }
  return { nodes, links };
}

async function enrichCountry(id: string) {
  const nodes: Node[] = [];
  const links: Link[] = [];
  const root: Node = { id: nid('country', id), label: id, type: 'country', properties: {} };
  nodes.push(root);

  // restcountries.com keyless
  const field = id.length <= 3 ? 'alpha' : 'name';
  const arr = await jget(`https://restcountries.com/v3.1/${field}/${encodeURIComponent(id)}?fields=name,cca3,capital,region,subregion,population,borders`);
  const c = Array.isArray(arr) ? arr[0] : arr;
  if (c && c.name) {
    root.label = c.name.common || id;
    root.properties = {
      capital: (c.capital || [])[0] || 'n/a',
      region: c.subregion || c.region || 'n/a',
      population: c.population ? c.population.toLocaleString() : 'n/a',
      code: c.cca3 || id,
    };
    for (const b of (c.borders || []).slice(0, 8)) {
      const bId = nid('country', b);
      nodes.push({ id: bId, label: b, type: 'country', properties: { code: b } });
      links.push({ source: root.id, target: bId, label: 'borders' });
    }
  } else {
    root.properties = { note: 'No country record' };
  }
  return { nodes, links };
}

async function enrichVessel(id: string, sp: URLSearchParams) {
  const nodes: Node[] = [];
  const links: Link[] = [];
  const mmsi = (sp.get('mmsi') || '').trim();
  const flagParam = (sp.get('flag') || '').trim();
  const dest = (sp.get('destination') || '').trim();
  const root: Node = { id: nid('vessel', id), label: id, type: 'vessel', properties: {} };
  nodes.push(root);

  const flagCountry = (mmsi.length >= 3 ? MMSI_MID[mmsi.slice(0, 3)] : '') || flagParam;
  root.properties = {
    mmsi: mmsi || 'n/a',
    flag: flagCountry || flagParam || 'Unknown',
    destination: dest || 'n/a',
  };

  if (flagCountry) {
    const cId = nid('country', flagCountry);
    nodes.push({ id: cId, label: flagCountry, type: 'country', properties: { role: 'Flag State' } });
    links.push({ source: root.id, target: cId, label: 'flagged in' });
  }
  if (dest) {
    const dId = nid('event', `dest:${dest}`);
    nodes.push({ id: dId, label: dest, type: 'event', properties: { role: 'Declared Destination' } });
    links.push({ source: root.id, target: dId, label: 'bound for' });
  }
  return { nodes, links };
}

function stub(type: string, id: string) {
  return {
    nodes: [{ id: nid(type, id), label: id, type, properties: { note: 'No keyless enrichment source for this entity type' } }],
    links: [] as Link[],
  };
}

export async function GET(req: Request) {
  const clientIp = getClientIp(req);
  if (isRateLimited(clientIp, 30, 60_000)) {
    return NextResponse.json({ error: 'Rate limit exceeded', nodes: [], links: [] }, { status: 429 });
  }

  const { searchParams } = new URL(req.url);
  const type = (searchParams.get('type') || '').toLowerCase().trim();
  const id = (searchParams.get('id') || '').trim();

  if (!type || !ALLOWED_TYPES.has(type)) {
    return NextResponse.json({ error: `Invalid type. Allowed: ${[...ALLOWED_TYPES].join(', ')}`, nodes: [], links: [] }, { status: 400 });
  }
  if (!id || id.length < 2 || id.length > 200) {
    return NextResponse.json({ error: 'Invalid id (2-200 chars)', nodes: [], links: [] }, { status: 400 });
  }

  try {
    let result;
    if (type === 'aircraft') result = await enrichAircraft(id, searchParams);
    else if (type === 'ip') result = await enrichIp(id);
    else if (type === 'country') result = await enrichCountry(id);
    else if (type === 'vessel') result = await enrichVessel(id, searchParams);
    else result = stub(type, id);

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'public, s-maxage=3600, stale-while-revalidate=7200' },
    });
  } catch (e) {
    console.error('[ORACLE] Entity enrich error:', e instanceof Error ? e.message : e);
    return NextResponse.json({ error: 'Enrichment failed', nodes: [], links: [] }, { status: 500 });
  }
}
