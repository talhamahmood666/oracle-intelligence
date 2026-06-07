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
    else result = stub(type, id);

    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'public, s-maxage=3600, stale-while-revalidate=7200' },
    });
  } catch (e) {
    console.error('[ORACLE] Entity enrich error:', e instanceof Error ? e.message : e);
    return NextResponse.json({ error: 'Enrichment failed', nodes: [], links: [] }, { status: 500 });
  }
}
