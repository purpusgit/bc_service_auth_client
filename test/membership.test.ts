/**
 * Membership check spec rev 4, M3 and M4 (specs auth-middleware/org-membership-check-spec.md; CLOSE-A2-AUTH-A01 #23):
 * `orgsMembership` asks orgs' GET /client/org-membership as the caller, and `requireOrgMembership` /
 * `requireOrgMembershipWith` decide from its answer, identically in Express and Fastify.
 */
import express from 'express';
import Fastify from 'fastify';
import request from 'supertest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createAuthClient, createFastifyAuth, orgsMembership, MEMBERSHIP_NO_TTL_MS, MEMBERSHIP_YES_TTL_MS } from '../src/index';

type Reply = { status: number; body: unknown };
let orgsReply: Reply;
let orgsSeen: http.IncomingHttpHeaders[] = [];
let orgsDelayMs = 0;
let server: http.Server;
let base: string;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    if (req.url?.startsWith('/token/validate')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ success: true, data: { userId: 'u-1' } }));
    }
    orgsSeen.push(req.headers);
    setTimeout(() => {
      res.writeHead(orgsReply.status, { 'content-type': 'application/json' });
      res.end(typeof orgsReply.body === 'string' ? orgsReply.body : JSON.stringify(orgsReply.body));
    }, orgsDelayMs);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));
beforeEach(() => {
  orgsSeen = [];
  orgsDelayMs = 0;
  orgsReply = { status: 200, body: { success: true, data: { is_member: true, is_admin: false, org_idfr: 7 } } };
});

const member = { status: 200, body: { success: true, data: { is_member: true, is_admin: false, org_idfr: 7 } } };
const adminOnly = { status: 200, body: { success: true, data: { is_member: false, is_admin: true, org_idfr: 7 } } };

function expressApp(opts?: Parameters<ReturnType<typeof createAuthClient>['requireOrgMembershipWith']>[0], now?: () => number) {
  const isMemberOf = orgsMembership({ orgsBaseUrl: `${base}/`, timeoutMs: 300 }, now ? { now } : {});
  const client = createAuthClient({ authServiceBaseUrl: base, isMemberOf });
  const app = express();
  app.use(express.json());
  const guard = opts ? client.requireOrgMembershipWith(opts) : client.requireOrgMembership;
  const send = (req: express.Request, res: express.Response) => res.json({ orgIdfr: (req as never as { orgIdfr?: number }).orgIdfr ?? null });
  app.get('/probe', client.requireAuth, guard, send);
  app.get('/orgs/:org/probe', client.requireAuth, guard, send);
  return app;
}
const call = (app: express.Express, headers: Record<string, string>, path = '/probe') =>
  request(app).get(path).set({ Authorization: 'Bearer tok-1', ...headers });

describe('M3: what orgs is asked, and what each answer becomes', () => {
  it('forwards the token and the three headers; a member gets through with orgIdfr', async () => {
    const res = await call(expressApp(), { 'x-org-id': '7', 'x-org-identifier': 'temple', 'x-flavor-code': 'japa' });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ orgIdfr: 7 });
    expect(orgsSeen[0]).toMatchObject({ authorization: 'Bearer tok-1', 'x-org-id': '7', 'x-org-identifier': 'temple', 'x-flavor-code': 'japa' });
  });

  it('x-org-identifier alone is enough; the install placeholder counts as absent', async () => {
    expect((await call(expressApp(), { 'x-org-identifier': 'temple' })).status).toBe(200);
    expect(orgsSeen[0]['x-org-id']).toBeUndefined();
    const placeholder = await call(expressApp(), { 'x-org-identifier': 'something' });
    expect(placeholder.status).toBe(403);
    expect(placeholder.body).toEqual({ error: 'organisation_required' });
    const both = await call(expressApp(), { 'x-org-id': '7', 'x-org-identifier': 'something' });
    expect(both.status).toBe(200);
    expect(orgsSeen.at(-1)!['x-org-identifier']).toBeUndefined();
  });

  it.each([
    [{ status: 403, body: { success: false, data: { code: 'ORG_SCOPE_MISMATCH' } } }, 403, 'ORG_SCOPE_MISMATCH'],
    [{ status: 403, body: { success: false, data: { code: 'ORG_NOT_MEMBER' } } }, 403, 'not_a_member_of_organisation'],
    [{ status: 403, body: 'not json' }, 403, 'not_a_member_of_organisation'],
    [{ status: 400, body: { success: false } }, 403, 'organisation_required'],
    [{ status: 401, body: { success: false } }, 401, 'invalid_token'],
    [{ status: 500, body: { success: false } }, 503, 'membership_check_unavailable'],
    [{ status: 404, body: {} }, 503, 'membership_check_unavailable'],
    [{ status: 200, body: { success: true, data: {} } }, 503, 'membership_check_unavailable'],
  ])('orgs %j -> %i %s', async (reply, status, error) => {
    orgsReply = reply as Reply;
    const res = await call(expressApp(), { 'x-org-id': '7' });
    expect(res.status).toBe(status);
    expect(res.body).toEqual({ error });
  });

  it('a timeout is 503, never yes', async () => {
    orgsDelayMs = 600;
    const res = await call(expressApp(), { 'x-org-id': '7' });
    expect(res.status).toBe(503);
  });

  it('standing is member or admin; membersOnly refuses an admin who is not a member', async () => {
    orgsReply = adminOnly;
    expect((await call(expressApp(), { 'x-org-id': '7' })).status).toBe(200);
    const res = await call(expressApp({ membersOnly: true }), { 'x-org-id': '7' });
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: 'not_a_member_of_organisation' });
  });

  it('orgFrom: the route organisation is the one sent as x-org-id', async () => {
    const app = expressApp({ orgFrom: (req: { params: { org: string } }) => req.params.org });
    expect((await call(app, { 'x-org-id': '9' }, '/orgs/7/probe')).status).toBe(200);
    expect(orgsSeen[0]['x-org-id']).toBe('7');
  });
});

describe('M4: the cache', () => {
  it('a yes is kept 60 s and never served past it', async () => {
    let t = 1_000;
    const app = expressApp(undefined, () => t);
    await call(app, { 'x-org-id': '7' });
    t += MEMBERSHIP_YES_TTL_MS - 1;
    await call(app, { 'x-org-id': '7' });
    expect(orgsSeen).toHaveLength(1);
    t += 2;
    await call(app, { 'x-org-id': '7' });
    expect(orgsSeen).toHaveLength(2);
  });

  it('a no is kept 5 s; a 401 and a 503 are never kept', async () => {
    let t = 1_000;
    orgsReply = { status: 403, body: { data: { code: 'ORG_NOT_MEMBER' } } };
    const app = expressApp(undefined, () => t);
    await call(app, { 'x-org-id': '7' });
    await call(app, { 'x-org-id': '7' });
    expect(orgsSeen).toHaveLength(1);
    t += MEMBERSHIP_NO_TTL_MS + 1;
    orgsReply = member;
    expect((await call(app, { 'x-org-id': '7' })).status).toBe(200);

    for (const reply of [{ status: 401, body: {} }, { status: 502, body: {} }]) {
      orgsSeen = [];
      orgsReply = reply;
      const fresh = expressApp(undefined, () => t);
      await call(fresh, { 'x-org-id': '8' });
      await call(fresh, { 'x-org-id': '8' });
      expect(orgsSeen).toHaveLength(2);
    }
  });

  it('the key is both headers as sent and the flavour: a cached yes never answers a different pair', async () => {
    const app = expressApp();
    await call(app, { 'x-org-id': '7', 'x-org-identifier': 'temple' });
    orgsReply = { status: 403, body: { data: { code: 'ORG_SCOPE_MISMATCH' } } };
    const res = await call(app, { 'x-org-id': '7', 'x-org-identifier': 'other' });
    expect(res.body).toEqual({ error: 'ORG_SCOPE_MISMATCH' });
    await call(app, { 'x-org-id': '7', 'x-org-identifier': 'temple', 'x-flavor-code': 'japa' });
    expect(orgsSeen).toHaveLength(3);
  });

  it('concurrent asks for one key share one call', async () => {
    orgsDelayMs = 50;
    const app = expressApp();
    await Promise.all([1, 2, 3].map(() => call(app, { 'x-org-id': '7' })));
    expect(orgsSeen).toHaveLength(1);
  });
});

describe('compatibility (Rule 66)', () => {
  it('a two-argument boolean predicate behaves as before', async () => {
    const seen: unknown[] = [];
    const client = createAuthClient({ authServiceBaseUrl: base, isMemberOf: (_p, org) => { seen.push(org); return org === '7'; } });
    const app = express();
    app.get('/probe', client.requireAuth, client.requireOrgMembership, (_req, res) => res.json({ ok: true }));
    expect((await request(app).get('/probe').set({ Authorization: 'Bearer t', 'x-org-id': '7' })).status).toBe(200);
    const no = await request(app).get('/probe').set({ Authorization: 'Bearer t', 'x-org-id': '8' });
    expect(no.status).toBe(403);
    expect(no.body).toEqual({ error: 'not_a_member_of_organisation' });
    expect(await client.isMemberOfOrganisation({ userId: 'u-1' }, '7')).toBe(true);
    expect(seen).toEqual(['7', '8', '7']);
  });

  it('orgsMembership without a bearer token is unknown (503), never yes', async () => {
    const ask = orgsMembership({ orgsBaseUrl: base });
    await expect(ask({ userId: 'u-1' }, '7')).rejects.toThrow();
  });

  it('orgsMembership refuses to build without orgsBaseUrl', () => {
    expect(() => orgsMembership({ orgsBaseUrl: '' })).toThrow();
  });
});

describe('Fastify: the same decisions', () => {
  async function fastifyCall(headers: Record<string, string>, opts?: { membersOnly?: boolean }) {
    const client = createAuthClient({ authServiceBaseUrl: base, isMemberOf: orgsMembership({ orgsBaseUrl: base, timeoutMs: 300 }) });
    const auth = createFastifyAuth(client);
    const app = Fastify();
    const guard = opts ? auth.requireOrgMembershipWith(opts) : auth.requireOrgMembership;
    app.get('/probe', { preHandler: [auth.requireAuth as never, guard as never] }, async (req) => ({ orgIdfr: (req as never as { orgIdfr?: number }).orgIdfr ?? null }));
    const res = await app.inject({ method: 'GET', url: '/probe', headers: { authorization: 'Bearer tok-f', ...headers } });
    await app.close();
    return res;
  }

  it('a member gets through with orgIdfr; a mismatch passes through; no organisation is refused', async () => {
    const ok = await fastifyCall({ 'x-org-id': '7' });
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toEqual({ orgIdfr: 7 });
    orgsReply = { status: 403, body: { data: { code: 'ORG_SCOPE_MISMATCH' } } };
    expect((await fastifyCall({ 'x-org-id': '7', 'x-org-identifier': 'x' })).json()).toEqual({ error: 'ORG_SCOPE_MISMATCH' });
    expect((await fastifyCall({})).json()).toEqual({ error: 'organisation_required' });
  });

  it('membersOnly refuses an admin who is not a member', async () => {
    orgsReply = adminOnly;
    expect((await fastifyCall({ 'x-org-id': '7' }, { membersOnly: true })).statusCode).toBe(403);
  });
});
