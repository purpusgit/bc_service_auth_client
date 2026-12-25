/*
 * ⛔ NO IMPORT FROM 'express'. This file used to open with
 * `import type { NextFunction, Request, RequestHandler, Response } from 'express'`.
 * The import was type-only and erased at build, but it survived into `dist/index.d.ts`,
 * so every consumer's `tsc` had to resolve express types to read this package's own
 * `createAuthClient` -- and the two Fastify adopters only compiled because their tsconfig
 * sets `skipLibCheck: true`. A dependency that is real but invisible unless one compiler
 * flag is off is not a dependency anyone chose. The types below describe exactly the
 * three properties this file touches (`req.headers`, `res.status(...).json(...)`, and
 * calling `next`), so express satisfies them structurally without being named.
 *
 * ⚠️ DELIBERATELY NO INDEX SIGNATURE on the request. `[key: string]: unknown` would be
 * the obvious way to allow `req.principal`, and it would break every caller: TypeScript
 * grants implicit index signatures to type aliases but NOT to interfaces, and express's
 * `Request` is an interface -- so it would stop being assignable to this type and every
 * adopter that passes a real request would fail to compile. The internal writes cast
 * instead -- the write in `requireAuth` and the read in `requireOrgMembership` -- which is
 * where the unsoundness belongs: inside the package, on two lines it owns, rather than in
 * a public type every consumer has to satisfy.
 */

/** The only part of a request this file reads or writes. */
export interface ExpressLikeRequest {
  headers: Record<string, string | string[] | undefined>;
}

/** The only part of a response this file uses, and only to refuse. */
export interface ExpressLikeResponse {
  status(code: number): { json(payload: unknown): unknown };
}

/**
 * An Express-shaped middleware. Structurally compatible with express's `RequestHandler`
 * in both directions the adopters need: mounting it (`app.get(path, client.requireAuth,
 * handler)`) and calling it (`await client.requireAuth(req, res, () => {})`).
 */
export type ExpressLikeHandler = (
  request: ExpressLikeRequest,
  response: ExpressLikeResponse,
  next: () => void,
) => void | Promise<void>;

import { introspect, type Introspection } from './introspect';
import { TtlCache } from './cache';
import {
  decideMembership,
  toVerdict,
  type MembershipContext,
  type MembershipVerdict,
  type OrgMembershipOptions,
} from './membership';

export type { Introspection };
export { TtlCache } from './cache';
export { createFastifyAuth } from './fastify';
export type { FastifyAuth, FastifyLikeRequest, FastifyLikeReply } from './fastify';
export { introspect };
export {
  orgsMembership,
  decideMembership,
  realOrgIdentifier,
  toVerdict,
  PLACEHOLDER_ORG_IDENTIFIER,
  MEMBERSHIP_YES_TTL_MS,
  MEMBERSHIP_NO_TTL_MS,
} from './membership';
export type {
  MembershipContext,
  MembershipVerdict,
  MembershipRefusal,
  OrgMembershipOptions,
  OrgsMembershipOptions,
  MembershipDecision,
} from './membership';

/**
 * Positive cache lifetime. THIS IS A SECURITY PARAMETER, NOT A TUNING KNOB, and it is
 * deliberately not configurable: it is the revocation reach. See the README section
 * "Revocation, and the 60 seconds" for why this number is the whole story.
 *
 * It is a CEILING, not a fixed lifetime: an entry whose token expires sooner expires
 * sooner. See the `positive.set` call in `resolve`.
 */
const POSITIVE_TTL_MS = 60_000;

/**
 * Negative cache lifetime. Short on purpose: a refusal that is cached too long makes a
 * restored session wait, and one that is not cached at all turns a credential-stuffing
 * flood into unthrottled load on /token/validate -- which costs the auth service a
 * database READ and a WRITE per call, and is the single point of failure for every
 * signed-in request in the estate. Also not configurable.
 *
 * ⚠️ It is reused in `resolve` as the throttle for a token whose remaining life reads as
 * NON-POSITIVE -- a clock-skew case, never an ordinary one. Two security parameters now
 * share one constant: raising this for the flood reason above would also widen that
 * throttle. They have the same shape (how long we may answer without asking again) and
 * the same safe direction (short), which is why one constant is right -- but a future
 * change to it has to be made with both in mind.
 */
const NEGATIVE_TTL_MS = 5_000;

const MAX_ENTRIES = 5_000;

/**
 * The token's own `exp`, as epoch milliseconds, or undefined when it cannot be read.
 *
 * ⚠️ THIS DECODES; IT DOES NOT VERIFY. It is called on exactly one path: immediately
 * after `introspect` returned `verified` for this token. A forged token, a bad signature
 * or an expiry the auth service rejected never reaches here -- it was refused and
 * negative-cached. So the claim is as trustworthy as the verdict that preceded it, and
 * reading it needs no key: `G1` holds, this package still verifies nothing locally.
 *
 * Anything that is not a JWT with a numeric `exp` returns undefined, and the entry takes
 * the full ceiling exactly as it did before.
 */
function tokenExpiryMs(token: string): number | undefined {
  const payload = token.split('.')[1];
  if (!payload) return undefined;

  try {
    const { exp } = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      exp?: unknown;
    };
    return typeof exp === 'number' && Number.isFinite(exp) ? exp * 1000 : undefined;
  } catch {
    return undefined;
  }
}

export interface Principal {
  /** The verified subject. The access token carries `{ userId }` and nothing else. */
  userId: string;
  /** Whatever `resolveLocalIdentity` returned, when one was supplied. */
  local?: unknown;
}

/**
 * Is this principal a member of this organisation? A boolean, or (M4) the richer verdict that carries the organisation orgs
 * resolved and why not. The third argument is optional and additive: a two-argument predicate is unaffected.
 * `orgsMembership` (./membership) is the ready-made one.
 */
export type MembershipPredicate = (
  principal: Principal,
  organisationId: string,
  context?: MembershipContext,
) => boolean | MembershipVerdict | Promise<boolean | MembershipVerdict>;

/**
 * What a resolver is given in addition to the principal.
 *
 * DELIBERATELY ONE FIELD. The obvious design is to hand the resolver the request, and it is
 * the wrong one: the request carries the `x-user-*` headers this package has just
 * overwritten, the organisation headers it validates but does not own, and a body and query
 * a resolver has no business reading. Passing it back would re-expose precisely what the
 * package spent effort normalising, and would invite a resolver to make authorisation
 * decisions, which requirement 11 forbids.
 *
 * Upstream resolution needs exactly one thing the principal does not carry: the caller's
 * bearer credential. So that is what it gets, and nothing else. When something else turns
 * out to be genuinely required, adding a field here is a deliberate act with a reason
 * attached — which handing over the whole request would have skipped.
 *
 * ⚠️ `bearerToken` IS A LIVE CREDENTIAL. It is the caller's, it is valid, and it is being
 * handed to service-supplied code. Use it to authenticate the one upstream call that
 * resolves this principal. Do not log it, do not store it, do not forward it anywhere the
 * caller did not intend, and do not use it to act on the caller's behalf beyond resolution.
 */
export interface ResolverContext {
  /** The verified bearer token the caller sent, without the "Bearer " prefix. */
  bearerToken: string;
}

export type LocalIdentityResolver = (
  principal: Principal,
  context: ResolverContext,
) => unknown | null | Promise<unknown | null>;

export interface AuthClientOptions {
  /** Required. No default, ever: an unset base URL must be a construction failure, not a silent fallback to somebody's sandbox. */
  authServiceBaseUrl: string;
  /** Required. The package ships no implementation and refuses to construct without one. */
  isMemberOf: MembershipPredicate;
  /**
   * Optional. Supply it if this service resolves the caller to something of its own —
   * a local user row, or an upstream call made AS the caller.
   *
   * Its result is cached alongside the principal for the positive lifetime, which is the
   * reason to put resolution here rather than in a handler after `requireAuth`: resolving
   * outside the package means rebuilding that caching, and an uncached per-request call to
   * the auth service is the load hazard the negative cache exists to prevent.
   */
  resolveLocalIdentity?: LocalIdentityResolver;
  /** Introspection timeout. Not a security parameter. */
  timeoutMs?: number;
}

export interface AuthClient {
  requireAuth: ExpressLikeHandler;
  requireOrgMembership: ExpressLikeHandler;
  /**
   * The framework-agnostic core: verify a bearer token and resolve its principal.
   *
   * This exists so a second framework can be a WRAPPER rather than a second
   * implementation. Everything that matters — the three-way classification, the 60s
   * positive cache, the 5s negative cache, the single-flight de-duplication and the
   * resolver contract — lives behind this one call. An adapter that re-implements any
   * of those is not an adapter.
   *
   * `requireAuth` is itself a thin adapter over this.
   */
  verify(bearerToken: string): Promise<Resolution>;
  /** The membership verdict, framework-agnostic. Throws only if the predicate throws. */
  isMemberOfOrganisation(principal: Principal, organisationId: string, context?: MembershipContext): Promise<boolean>;
  /** The richer verdict (M4): standing, isMember, the organisation orgs resolved, and why not. Throws only if the predicate throws. */
  membershipOf(principal: Principal, organisationId: string, context?: MembershipContext): Promise<MembershipVerdict>;
  /** requireOrgMembership with options: `membersOnly`, and `orgFrom` for an organisation in the path, query or body. */
  requireOrgMembershipWith(options: OrgMembershipOptions): ExpressLikeHandler;
  invalidate(token: string): void;
  clear(): void;
}

export type Resolution =
  | { kind: 'verified'; principal: Principal }
  | { kind: 'refused' }
  | { kind: 'indeterminate'; reason: string };

/**
 * Every `x-user-*` header the caller sent is DELETED and the canonical ones re-set from
 * the verified principal. Substitute, never validate: validating still trusts the caller
 * to send something, and any path that skips the comparison restores the impersonation.
 *
 * The live Flutter client sends `x-user-identifier`; service_orbit_orgs writes
 * `x-user-id` after verifying and reads that downstream. Both are set here so a service
 * reading either gets the verified value. `x-user-idfr` was a forgeable header that
 * service_orbit_orgs has already removed -- deleting the whole prefix means a header
 * nobody has thought of yet cannot be smuggled past this either.
 */
function substituteUserHeaders(req: ExpressLikeRequest, principal: Principal): void {
  for (const name of Object.keys(req.headers)) {
    if (name.toLowerCase().startsWith('x-user-')) delete req.headers[name];
  }
  req.headers['x-user-id'] = principal.userId;
  req.headers['x-user-identifier'] = principal.userId;
}

/**
 * `internals` is a TEST SEAM and is not part of the supported options. It exists so the
 * conformance suite can drive the 60s and 5s lifetimes deterministically instead of
 * sleeping, and so those tests can fail. Production callers pass one argument.
 */
export function createAuthClient(
  options: AuthClientOptions,
  internals: { now?: () => number } = {},
): AuthClient {
  // Construction-time gates. A missing dependency is a startup crash, never a runtime
  // pass -- the failure mode this package exists to remove is a control that looks
  // present and binds nothing.
  if (!options || typeof options !== 'object') {
    throw new Error('createAuthClient: options are required');
  }
  if (typeof options.authServiceBaseUrl !== 'string' || options.authServiceBaseUrl === '') {
    throw new Error(
      'createAuthClient: authServiceBaseUrl is required. There is deliberately no default — ' +
        'a service that cannot reach the auth service must fail to start, not fall back.',
    );
  }
  if (typeof options.isMemberOf !== 'function') {
    throw new Error(
      'createAuthClient: isMemberOf is required. This package ships no membership ' +
        'implementation and will not construct without one. It must not default to true, ' +
        'and "no organisation sent" must not mean "no check" — see requireOrgMembership.',
    );
  }
  if (
    options.resolveLocalIdentity !== undefined &&
    typeof options.resolveLocalIdentity !== 'function'
  ) {
    throw new Error('createAuthClient: resolveLocalIdentity, when supplied, must be a function');
  }

  const baseUrl = options.authServiceBaseUrl.replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs ?? 5_000;
  const { isMemberOf, resolveLocalIdentity } = options;

  // There is no stale mode. An expired entry must not be served even during an outage:
  // 60 seconds is the revocation reach, and serving past it silently extends it.
  const now = internals.now ?? Date.now;
  const positive = new TtlCache<Principal>(MAX_ENTRIES, POSITIVE_TTL_MS, now);
  const negative = new TtlCache<true>(MAX_ENTRIES, NEGATIVE_TTL_MS, now);
  const inFlight = new Map<string, Promise<Resolution>>();

  async function resolve(token: string): Promise<Resolution> {
    const warm = positive.get(token);
    if (warm) return { kind: 'verified', principal: warm };
    if (negative.get(token)) return { kind: 'refused' };

    const existing = inFlight.get(token);
    if (existing) return existing;

    const pending = (async (): Promise<Resolution> => {
      const outcome = await introspect(baseUrl, token, timeoutMs);

      if (outcome.kind === 'refused') {
        negative.set(token, true);
        return { kind: 'refused' };
      }

      if (outcome.kind === 'indeterminate') {
        // NEVER write the negative cache from an indeterminate result. A flapping auth
        // service would otherwise poison every credential it touches for 5 seconds at a
        // time, converting a partial outage into a total one.
        return outcome;
      }

      let principal: Principal = { userId: outcome.userId };

      if (resolveLocalIdentity) {
        let local: unknown;
        try {
          local = await resolveLocalIdentity(principal, { bearerToken: token });
        } catch {
          // The resolver's own dependency is down. That is not this credential being
          // bad, so it is indeterminate and is NOT negative-cached. The donor's
          // `catch {}` here is exactly what minted a fleet-wide identity of zero.
          return {
            kind: 'indeterminate',
            reason: 'local identity resolver failed',
          };
        }
        if (local === null || local === undefined) {
          // Verified principal, no local row. REFUSE. Never proceed as a placeholder
          // identity and never defer the decision to a downstream check.
          negative.set(token, true);
          return { kind: 'refused' };
        }
        principal = { userId: outcome.userId, local };
      }

      // THE ENTRY NEVER OUTLIVES THE TOKEN. The 60s bounds how long a REVOKED credential
      // keeps working; it was also, accidentally, a floor on how long an EXPIRED one did,
      // because nothing here carried the token's own `exp`.
      //
      // The floor covers CLOCK SKEW, and ONLY the non-positive case. `/token/validate`
      // enforces expiry twice over, so a genuinely expired token comes back refused and is
      // negative-cached -- but if our clock runs ahead of the auth service's, a token it
      // still accepts reads as already expired here, the entry is written already-expired,
      // and the negative cache is never written either because the verdict was `verified`.
      // Every request would then re-introspect with nothing throttling it, against B1/B2.
      //
      // ⚠️ Flooring EVERY token would reintroduce the defect at smaller scale: one with a
      // second of genuine life left would be cached for five and served past its own `exp`
      // for four. Every token passes through its last five seconds, so that is the happy
      // path, not an edge. Skew is the only thing that makes `remaining` non-positive, so
      // that is the only case the floor touches.
      //
      // This governs the CACHE. The request in hand is still served `verified` -- the auth
      // service just said so -- as are any single-flight waiters on it.
      const expiresAtMs = tokenExpiryMs(token);
      const remaining = expiresAtMs === undefined ? undefined : expiresAtMs - now();

      positive.set(
        token,
        principal,
        remaining === undefined ? undefined : remaining > 0 ? remaining : NEGATIVE_TTL_MS,
      );

      return { kind: 'verified', principal };
    })().finally(() => inFlight.delete(token));

    inFlight.set(token, pending);
    return pending;
  }

  const requireAuth: ExpressLikeHandler = async (
    req: ExpressLikeRequest,
    res: ExpressLikeResponse,
    next: () => void,
  ) => {
    const header = req.headers.authorization;
    if (typeof header !== 'string' || !header.startsWith('Bearer ') || header.length <= 7) {
      res.status(401).json({ error: 'missing_bearer_token' });
      return;
    }

    const result = await resolve(header.slice(7));

    if (result.kind === 'refused') {
      res.status(401).json({ error: 'invalid_token' });
      return;
    }

    if (result.kind === 'indeterminate') {
      // 503, not 401. The credential was never judged, and telling the user it is
      // invalid sends the app into a token refresh that cannot help.
      res.status(503).json({ error: 'auth_service_unavailable', detail: result.reason });
      return;
    }

    (req as ExpressLikeRequest & { principal?: Principal }).principal = result.principal;
    substituteUserHeaders(req, result.principal);
    next();
  };

  /**
   * Organisation membership. Mount this AFTER requireAuth on org-scoped routes only.
   *
   * The organisation headers are passed through completely untouched -- this handler
   * reads `x-org-id` and adds a verdict; it never sets, clears or derives organisation
   * context. The access token carries no organisation, so there is nothing to derive it
   * from, and substituting it would empty it on every request.
   *
   * Omitting the header is NOT a bypass: a route that asks for this check refuses when
   * no organisation is named.
   */
  const membershipOf = async (principal: Principal, organisationId: string, context?: MembershipContext) =>
    toVerdict(await isMemberOf(principal, organisationId, context));

  /**
   * M3/M4: the organisation comes from `orgFrom` (path, query or body) when the route names one, else `x-org-id`; a real
   * `x-org-identifier` alone is enough (the install placeholder counts as absent). Orgs' answer decides: the organisation
   * it resolved is handed to the handler as `req.orgIdfr`, `ORG_SCOPE_MISMATCH` passes through, every other refusal is
   * `not_a_member_of_organisation`, and only an unknown answer is 503.
   */
  const membershipHandler =
    (opts: OrgMembershipOptions = {}): ExpressLikeHandler =>
    async (req: ExpressLikeRequest, res: ExpressLikeResponse, next: () => void) => {
      const principal = (req as ExpressLikeRequest & { principal?: Principal }).principal;
      if (!principal) {
        // Wiring error, not a caller error: requireOrgMembership without requireAuth.
        res.status(500).json({ error: 'auth_middleware_misordered' });
        return;
      }
      const decision = await decideMembership(
        req.headers,
        opts.orgFrom ? opts.orgFrom(req as never) : null,
        opts,
        (organisationId, context) => membershipOf(principal, organisationId, context),
      );
      if (!decision.ok) {
        res.status(decision.status).json(decision.body);
        return;
      }
      const verdicted = req as ExpressLikeRequest & { membership?: MembershipVerdict; orgIdfr?: number };
      verdicted.membership = decision.verdict;
      if (decision.verdict.orgIdfr !== null) verdicted.orgIdfr = decision.verdict.orgIdfr;
      next();
    };

  /**
   * Organisation membership. Mount this AFTER requireAuth on org-scoped routes only. The organisation headers are passed
   * through untouched: this reads them and adds a verdict, never sets or clears organisation context. Omitting them is
   * NOT a bypass: a route that asks for this check refuses when no organisation is named.
   */
  const requireOrgMembership: ExpressLikeHandler = membershipHandler();

  return {
    requireAuth,
    requireOrgMembership,
    verify: resolve,
    isMemberOfOrganisation: async (principal: Principal, organisationId: string, context?: MembershipContext) =>
      (await membershipOf(principal, organisationId, context)).standing,
    membershipOf,
    requireOrgMembershipWith: (opts: OrgMembershipOptions) => membershipHandler(opts),
    invalidate(token: string) {
      positive.delete(token);
      negative.delete(token);
    },
    clear() {
      positive.clear();
      negative.clear();
    },
  };
}
