/**
 * M3 C2.6 (specs central-moderation/spec-mod-m3-suspension.md rev 3.2): service_auth answers 403 `ACCOUNT_SUSPENDED`
 * for a suspended account. The package passes it through as a 403 (not 503, not 401), carries only the three
 * suspension fields, caches it as a refusal for 5 s, and leaves every other 403 as it was (indeterminate, 503).
 */
import express from 'express';
import Fastify from 'fastify';
import request from 'supertest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createAuthClient, createFastifyAuth, suspensionFrom } from '../src/index';

let reply: { status: number; body: unknown };
let calls = 0;
let authServer: http.Server;
let base: string;

const SUSPENDED = { success: false, message: 'ACCOUNT_SUSPENDED', code: 'ACCOUNT_SUSPENDED', reason_code: 'spam', expires_at: '2027-01-01T00:00:00.000Z', note: 'never forwarded' };

beforeAll(async () => {
  authServer = http.createServer((_req, res) => {
    calls += 1;
    res.writeHead(reply.status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(reply.body));
  });
  await new Promise<void>((r) => authServer.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(authServer.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => authServer.close(() => r())));
beforeEach(() => {
  calls = 0;
  reply = { status: 403, body: SUSPENDED };
});

function expressApp() {
  const client = createAuthClient({ authServiceBaseUrl: base, isMemberOf: () => false, timeoutMs: 500 });
  const app = express();
  app.get('/probe', client.requireAuth, (_req, res) => res.json({ ok: true }));
  return app;
}

describe('C2.6: a suspended account', () => {
  it('Express: 403 account_suspended with code, reason_code and expires_at only', async () => {
    const res = await request(expressApp()).get('/probe').set('Authorization', 'Bearer t-1');
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: 'account_suspended', code: 'ACCOUNT_SUSPENDED', reason_code: 'spam', expires_at: '2027-01-01T00:00:00.000Z' });
  });

  it('Fastify: the same 403 and body', async () => {
    const client = createAuthClient({ authServiceBaseUrl: base, isMemberOf: () => false, timeoutMs: 500 });
    const app = Fastify();
    const auth = createFastifyAuth(client);
    app.get('/probe', { preHandler: auth.requireAuth }, async () => ({ ok: true }));
    const res = await app.inject({ method: 'GET', url: '/probe', headers: { authorization: 'Bearer t-2' } });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({ error: 'account_suspended', code: 'ACCOUNT_SUSPENDED', reason_code: 'spam', expires_at: '2027-01-01T00:00:00.000Z' });
    await app.close();
  });

  it('is cached as a refusal: a second call within 5 s answers the same 403 without asking auth', async () => {
    const app = expressApp();
    await request(app).get('/probe').set('Authorization', 'Bearer t-3');
    const second = await request(app).get('/probe').set('Authorization', 'Bearer t-3');
    expect(second.status).toBe(403);
    expect(second.body.code).toBe('ACCOUNT_SUSPENDED');
    expect(calls).toBe(1);
  });

  it('a suspension inside ApiResponse data is read too', async () => {
    reply = { status: 403, body: { success: false, data: { code: 'ACCOUNT_SUSPENDED', reason_code: null } } };
    const res = await request(expressApp()).get('/probe').set('Authorization', 'Bearer t-4');
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: 'account_suspended', code: 'ACCOUNT_SUSPENDED', reason_code: null, expires_at: null });
  });
});

describe('C2.6: every other 403 is unchanged', () => {
  it.each([
    ['another code', { code: 'FORBIDDEN' }],
    ['no body', 'not json'],
  ])('%s: 503, never cached', async (_n, body) => {
    reply = { status: 403, body };
    const app = expressApp();
    const res = await request(app).get('/probe').set('Authorization', 'Bearer t-5');
    expect(res.status).toBe(503);
    await request(app).get('/probe').set('Authorization', 'Bearer t-5');
    expect(calls).toBe(2);
  });

  it('a 401 is still invalid_token', async () => {
    reply = { status: 401, body: SUSPENDED };
    const res = await request(expressApp()).get('/probe').set('Authorization', 'Bearer t-6');
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: 'invalid_token' });
  });

  it('suspensionFrom refuses anything that is not a suspension', () => {
    expect(suspensionFrom(null)).toBeNull();
    expect(suspensionFrom({ code: 'ACCOUNT_READ_ONLY' })).toBeNull();
    expect(suspensionFrom({ data: { code: 'x' } })).toBeNull();
    expect(suspensionFrom({ code: 'ACCOUNT_SUSPENDED', reason_code: 7 })).toEqual({ code: 'ACCOUNT_SUSPENDED', reason_code: null, expires_at: null });
  });
});
