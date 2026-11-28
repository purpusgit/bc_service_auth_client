/**
 * COURIER-1 (specs#2200), NLQ-01's F1: a delegation (a chat channel grant) must never pass as a person's session on a route that did not ask for one,
 * and a route that does take one sees its kind, scope, audience and jti. Run against a real stubbed auth service on a real socket, both adapters.
 */
import express from 'express';
import request from 'supertest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import Fastify from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createAuthClient, createFastifyAuth, type Principal } from '../src/index';

type Answer = 'session' | 'grant' | 'no-typ' | 'future-typ';
let answer: Answer = 'session';
const paths: string[] = [];
let server: http.Server;
let base: string;

const GRANT = { userId: 'u-9', typ: 'delegation', act: { id: 'courier', kind: 'service' }, scope: 'nlq.channel', gnt: 'link-1', jti: 'jti-1', exp: 9999999999, aud: 'service_orbit_analytics' };

beforeAll(async () => {
  server = http.createServer((req, res) => {
    paths.push(`${req.method} ${req.url}`);
    const data =
      req.url === '/token/validate' ? { userId: 'u-1' }
      : answer === 'grant' ? GRANT
      : answer === 'no-typ' ? { userId: 'u-9' }
      : answer === 'future-typ' ? { userId: 'u-9', typ: 'something-new' }
      : { userId: 'u-1', typ: 'session', exp: 9999999999 };
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ success: true, data }));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));
beforeEach(() => { answer = 'session'; paths.length = 0; });

const clientFor = (introspection?: 'validate' | 'introspect') =>
  createAuthClient({ authServiceBaseUrl: base, isMemberOf: () => false, timeoutMs: 500, ...(introspection ? { introspection } : {}) });

function expressApp(client: ReturnType<typeof clientFor>) {
  const app = express();
  let ran = 0;
  app.get('/plain', client.requireAuth, (req, res) => { ran += 1; res.json({ principal: (req as express.Request & { principal?: Principal }).principal, headers: req.headers['x-user-id'] ?? null }); });
  app.get('/grant', client.requireAuthAnyKind, (req, res) => { ran += 1; res.json({ principal: (req as express.Request & { principal?: Principal }).principal }); });
  return { app, ran: () => ran };
}

describe('the default is unchanged: /token/validate, every principal a session', () => {
  it('calls /token/validate and the principal is a session with no scope, audience or jti', async () => {
    const { app } = expressApp(clientFor());
    const res = await request(app).get('/plain').set('Authorization', 'Bearer t1');
    expect(res.status).toBe(200);
    expect(res.body.principal).toEqual({ userId: 'u-1', kind: 'session' });
    expect(paths).toEqual(['POST /token/validate']);
  });

  it('an unknown introspection option fails at construction', () => {
    expect(() => createAuthClient({ authServiceBaseUrl: base, isMemberOf: () => false, introspection: 'x' as never })).toThrow(/introspection/);
  });
});

describe('introspect mode (Express)', () => {
  it('asks /token/introspect; a session answers as a session on both routes', async () => {
    const { app } = expressApp(clientFor('introspect'));
    expect((await request(app).get('/plain').set('Authorization', 'Bearer s1')).body.principal).toEqual({ userId: 'u-1', kind: 'session' });
    expect((await request(app).get('/grant').set('Authorization', 'Bearer s1')).status).toBe(200);
    expect(paths).toEqual(['POST /token/introspect']); // the second route came from the cache
  });

  it('a channel grant is REFUSED 403 on requireAuth (the handler never runs, no header is set) and reaches requireAuthAnyKind with its kind, scope, aud and jti', async () => {
    answer = 'grant';
    const { app, ran } = expressApp(clientFor('introspect'));
    const refused = await request(app).get('/plain').set('Authorization', 'Bearer g1').set('x-user-id', 'forged');
    expect([refused.status, refused.body]).toEqual([403, { error: 'token_kind_not_allowed' }]);
    expect(ran()).toBe(0);
    const taken = await request(app).get('/grant').set('Authorization', 'Bearer g1');
    expect(taken.status).toBe(200);
    expect(taken.body.principal).toEqual({ userId: 'u-9', kind: 'delegation', scope: 'nlq.channel', aud: 'service_orbit_analytics', jti: 'jti-1' });
    // The cached principal is still kind-checked on every route: the same token on requireAuth is refused again.
    expect((await request(app).get('/plain').set('Authorization', 'Bearer g1')).status).toBe(403);
    expect(paths).toEqual(['POST /token/introspect']);
  });

  it('an answer with no typ, or a typ nobody knows, is a delegation, never a session', async () => {
    for (const a of ['no-typ', 'future-typ'] as const) {
      answer = a;
      const { app } = expressApp(clientFor('introspect'));
      const res = await request(app).get('/plain').set('Authorization', `Bearer ${a}`);
      expect([a, res.status]).toEqual([a, 403]);
      const any = await request(app).get('/grant').set('Authorization', `Bearer ${a}`);
      expect(any.body.principal).toMatchObject({ userId: 'u-9', kind: 'delegation' });
      expect(any.body.principal.scope).toBeUndefined();
    }
  });
});

describe('introspect mode (Fastify)', () => {
  it('requireAuth refuses a grant 403; requireAuthAnyKind passes it with its claims', async () => {
    answer = 'grant';
    const auth = createFastifyAuth(clientFor('introspect'));
    const app = Fastify();
    let ran = 0;
    app.get('/plain', { preHandler: [auth.requireAuth as never] }, async () => { ran += 1; return { ok: true }; });
    app.get('/grant', { preHandler: [auth.requireAuthAnyKind as never] }, async (req) => ({ principal: (req as { principal?: Principal }).principal }));
    const refused = await app.inject({ method: 'GET', url: '/plain', headers: { authorization: 'Bearer fg1' } });
    expect([refused.statusCode, refused.json()]).toEqual([403, { error: 'token_kind_not_allowed' }]);
    expect(ran).toBe(0);
    const taken = await app.inject({ method: 'GET', url: '/grant', headers: { authorization: 'Bearer fg1' } });
    expect(taken.statusCode).toBe(200);
    expect(taken.json().principal).toEqual({ userId: 'u-9', kind: 'delegation', scope: 'nlq.channel', aud: 'service_orbit_analytics', jti: 'jti-1' });
  });

  it('a session passes both', async () => {
    const auth = createFastifyAuth(clientFor('introspect'));
    const app = Fastify();
    app.get('/plain', { preHandler: [auth.requireAuth as never] }, async (req) => ({ kind: (req as { principal?: Principal }).principal?.kind }));
    const ok = await app.inject({ method: 'GET', url: '/plain', headers: { authorization: 'Bearer fs1' } });
    expect([ok.statusCode, ok.json()]).toEqual([200, { kind: 'session' }]);
  });
});
