// A stub of Spare's UAE API (Phase 5 plan P5-2, slice 5C), served in process
// through the `fetch` the adapter is given, so the adapter runs the rail
// contract and its own tests before Spare's sandbox opens. It is hand-written
// from Spare's published contract (`uae.json`) and its guides, never a copy
// of them, and it holds the adapter to what Spare checks:
// - a session from the app ID and API key, a bearer on every call (`401`
//   otherwise), the refresh token rotated on every use, the UAE tenant named;
// - each signed write's `x-signature` checked with our public key over the
//   body's canonical form (`403 permission_denied` otherwise);
// - the shapes Spare answers with, its error codes, and its webhooks: ES256
//   JWTs signed with the stub's own key, served at `/webhook/jwks`.
// `bank` plays the business at its bank and the bank's later answers; a test
// can tell the next call to hang, fail on the network, lose its answer after
// the work is done, or answer with an error of its choosing.
// Keys are made when a stub is, never kept in the repository.
import { generateKeyPairSync, type KeyObject, sign } from 'node:crypto';

import type { Clock } from '../../../../shared-kernel/index.ts';
import type { SpareFetch } from './spare-http.ts';
import { canonicalBody, es256Holds } from './spare-signing.ts';

export const STUB_API = 'https://api.spare-stub.invalid';
export const STUB_PAGES = 'https://pages.spare-stub.invalid';
export const STUB_ISSUER = 'https://issuer.spare-stub.invalid';
export const STUB_CLIENT = 'cli_stub_agentx';

/** What the next matching call does instead of answering as Spare would. */
export type StubFailure = 'hang' | 'network' | 'lose_answer' | { readonly status: number; readonly code: string };

/** A name check's fixture: the bank's answer for an IBAN, or `none` for the standard's 204. */
export type NameFixture =
  'none' | { readonly result: string; readonly beneficiaryName?: string; readonly accountStatus?: string };

export interface SpareStubOptions {
  readonly clock: Clock;
  /** The public half of the adapter's signing key, as Spare's dashboard holds it. */
  readonly requestKey: KeyObject;
  readonly appId: string;
  readonly apiKey: string;
  readonly tokenSeconds?: number;
  readonly refreshSeconds?: number;
  /** The name check's answer per IBAN; an IBAN not named answers 204. */
  readonly nameChecks?: Readonly<Record<string, NameFixture>>;
}

/** What a stubbed payment says, as the bank's `Data` does. */
export interface StubPayment {
  readonly Status: string;
  readonly StatusUpdateDateTime?: string;
  readonly RejectReasonCode?: readonly { readonly Code: string; readonly Description?: string }[];
  readonly PaymentRail?: string;
}

interface Creditor {
  readonly id: string;
  readonly schemeName: string;
  readonly identification: string;
  readonly name?: string;
}

interface PaymentRequest {
  readonly id: string;
  readonly merchantReference: string;
  readonly creditors: readonly Creditor[];
  readonly maxAmountMinor: bigint;
  readonly currency: string;
}

interface Consent {
  readonly consentId: string;
  readonly paymentRequestId: string;
  status: string;
  readonly debtorAccount: { readonly schemeName: string; readonly identification: string; readonly name?: string };
  readonly expiresAt: string | null;
}

interface Transaction {
  readonly id: string;
  readonly mandateId: string;
  status: string;
  readonly amountMinor: bigint;
  readonly creditorAccountId: string;
  readonly executionDate: string;
  paymentId?: string;
}

type Json = Record<string, unknown>;

/** What a handler answers: a status and a body, or no body (204). */
interface Answer {
  readonly status: number;
  readonly body?: unknown;
}

const ok = (data: unknown): Answer => ({ status: 200, body: { data, error: null, errorDescription: null } });
const error = (status: number, code: string): Answer => ({ status, body: { code, message: code, details: {} } });

const AMOUNT = /^\d{1,16}\.\d{2}$/;
const minorOf = (amount: unknown): bigint | undefined =>
  typeof amount === 'string' && AMOUNT.test(amount) ? BigInt(amount.replace('.', '')) : undefined;

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');

export function createSpareStub(options: SpareStubOptions) {
  const { clock, requestKey, appId, apiKey, tokenSeconds = 900, refreshSeconds = 3600, nameChecks = {} } = options;
  let counter = 0;
  const next = (prefix: string): string => {
    counter += 1;
    return `${prefix}_${String(counter).padStart(6, '0')}`;
  };
  const bearers = new Map<string, number>();
  const refreshes = new Map<string, number>();
  const requests = new Map<string, PaymentRequest>();
  const consents = new Map<string, Consent>();
  const mandates = new Map<string, { readonly id: string; readonly consentId: string }>();
  const transactions = new Map<string, Transaction>();
  const payments = new Map<string, StubPayment>();
  /** Rows a test adds to every mandate's transaction list, as Spare might answer them. */
  const listedAlso: unknown[] = [];
  /** Fields a test sets on a transaction's own list row, as Spare might give them. */
  const listedAs = new Map<string, Json>();
  const failures: { readonly failure: StubFailure; readonly path: string }[] = [];
  const calls: { readonly method: string; readonly path: string; readonly body: string }[] = [];
  const counts = { sessions: 0, refreshes: 0, jwks: 0 };
  let webhookKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  let webhookKid = next('kid');

  const nowMs = (): number => clock.now().getTime();

  function session(): Answer {
    const bearer = next('bearer');
    const refresh = next('refresh');
    bearers.set(bearer, nowMs() + tokenSeconds * 1000);
    refreshes.set(refresh, nowMs() + refreshSeconds * 1000);
    return {
      status: 200,
      body: {
        access_token: bearer,
        expires_in: tokenSeconds,
        refresh_token: refresh,
        refresh_expires_in: refreshSeconds,
        type: 'Bearer',
      },
    };
  }

  function newSession(headers: Headers): Answer {
    if (headers.get('app-id') !== appId || headers.get('x-api-key') !== apiKey) return error(401, 'unauthenticated');
    counts.sessions += 1;
    return session();
  }

  function refreshSession(headers: Headers): Answer {
    const refresh = headers.get('refresh-token') ?? '';
    const until = refreshes.get(refresh);
    if (until === undefined || nowMs() >= until) return error(401, 'unauthenticated');
    // Rotation: a refresh token works once.
    refreshes.delete(refresh);
    counts.refreshes += 1;
    return session();
  }

  function jwks(): Answer {
    counts.jwks += 1;
    const jwk = webhookKey.publicKey.export({ format: 'jwk' });
    return { status: 200, body: { keys: [{ ...jwk, kid: webhookKid, alg: 'ES256', use: 'sig' }] } };
  }

  /** Whether a signed write's `x-signature` holds over its body's canonical form, as Spare checks it. */
  function signatureHolds(headers: Headers, body: Json): boolean {
    const [header = '', payload, signature = ''] = (headers.get('x-signature') ?? '').split('.');
    if (payload !== '' || Buffer.from(header, 'base64url').toString('utf8') !== '{"alg":"ES256"}') return false;
    const canonical = Buffer.from(canonicalBody(body), 'utf8').toString('base64url');
    return es256Holds(`${header}.${canonical}`, Buffer.from(signature, 'base64url'), requestKey);
  }

  function createPaymentRequest(body: Json): Answer {
    const instructions = body.instructions as Json | undefined;
    const schedule = instructions?.periodicSchedule as Json | undefined;
    const maxAmount = schedule?.maxAmount as Json | undefined;
    const maxAmountMinor = minorOf(maxAmount?.amount);
    const primary = body.creditorAccount as Omit<Creditor, 'id'> | undefined;
    const extra = (body.additionalCreditorAccounts as Omit<Creditor, 'id'>[] | undefined) ?? [];
    if (
      body.type !== 'VariableOnDemand' ||
      typeof body.merchantReference !== 'string' ||
      typeof body.purpose !== 'string' ||
      primary === undefined ||
      maxAmountMinor === undefined ||
      extra.length > 9
    ) {
      return error(400, 'invalid_argument');
    }
    const id = next('pr');
    const creditors = [primary, ...extra].map((account) => ({ ...account, id: next('ba') }));
    requests.set(id, {
      id,
      merchantReference: body.merchantReference,
      creditors,
      maxAmountMinor,
      currency: String(maxAmount?.currency),
    });
    const [creditorAccount, ...additionalCreditorAccounts] = creditors;
    return ok({
      id,
      internalReference: next('ref'),
      status: 'New',
      type: 'VariableOnDemand',
      redirectUrl: `${STUB_PAGES}/pis/${id}`,
      creditorAccount,
      additionalCreditorAccounts,
      isCopVerified: false,
      createdAt: clock.now().toISOString(),
      updatedAt: clock.now().toISOString(),
    });
  }

  const consentAnswer = (consent: Consent) => {
    const request = requests.get(consent.paymentRequestId);
    const [creditor] = request?.creditors ?? [];
    return {
      consentId: consent.consentId,
      status: consent.status,
      externalReference: request?.merchantReference ?? null,
      expiresAt: consent.expiresAt,
      createdAt: clock.now().toISOString(),
      debtorAccount: consent.debtorAccount,
      creditorAccount: creditor,
      paymentConsentType: 'VariableOnDemand',
    };
  };

  function reconciliation(paymentRequestId: string): Answer {
    const request = requests.get(paymentRequestId);
    if (request === undefined) return error(404, 'not_found');
    const ofRequest = [...mandates.values()].filter(
      (mandate) => consents.get(mandate.consentId)?.paymentRequestId === paymentRequestId,
    );
    return ok({
      paymentRequest: { id: request.id, internalReference: 'ref', status: 'Scheduled' },
      payments: [],
      mandates: ofRequest.map((mandate) => ({
        id: mandate.id,
        status: 'ACTIVE',
        consentId: mandate.consentId,
        transactions: [...transactions.values()]
          .filter((each) => each.mandateId === mandate.id)
          .map((each) => ({
            id: each.id,
            status: each.status,
            ...(each.paymentId !== undefined && {
              payment: { id: each.paymentId, status: 'Stored', consentId: mandate.consentId },
            }),
          })),
      })),
    });
  }

  function schedule(body: Json): Answer {
    const mandate = typeof body.mandateId === 'string' ? mandates.get(body.mandateId) : undefined;
    const consent = mandate === undefined ? undefined : consents.get(mandate.consentId);
    const request = consent === undefined ? undefined : requests.get(consent.paymentRequestId);
    if (mandate === undefined || consent === undefined || request === undefined) return error(400, 'invalid_argument');
    if (consent.status !== 'Authorized') return error(400, 'failed_precondition');
    const amount = body.amount as Json | undefined;
    const amountMinor = minorOf(amount?.amount);
    const creditor = request.creditors.find((each) => each.id === body.creditorAccountId);
    if (amountMinor === undefined || amount?.currency !== request.currency || creditor === undefined) {
      return error(400, 'invalid_argument');
    }
    if (typeof body.executionDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(body.executionDate)) {
      return error(400, 'invalid_argument');
    }
    // The consent's limit per payment: Spare refuses a debit past it at schedule (research §3).
    if (amountMinor > request.maxAmountMinor) return error(400, 'failed_precondition');
    const id = next('tx');
    transactions.set(id, {
      id,
      mandateId: mandate.id,
      status: 'PENDING',
      amountMinor,
      creditorAccountId: creditor.id,
      executionDate: body.executionDate,
    });
    return ok({
      id,
      mandateId: mandate.id,
      status: 'PENDING',
      isApproved: true,
      approvedAmount: 0,
      maxAmount: 0,
      isVariable: true,
    });
  }

  /** A transaction as `MandateTransactionResponse` gives it, its amount a JSON number as `uae.json` has it. */
  function listRow(each: Transaction): Json {
    const mandate = mandates.get(each.mandateId);
    const request = requests.get(consents.get(mandate?.consentId ?? '')?.paymentRequestId ?? '');
    return {
      id: each.id,
      mandateId: each.mandateId,
      status: each.status,
      isApproved: true,
      approvedAmount: Number(each.amountMinor) / 100,
      maxAmount: 0,
      isVariable: true,
      executionDate: `${each.executionDate}T00:00:00Z`,
      creditorAccount: request?.creditors.find((one) => one.id === each.creditorAccountId) ?? null,
      ...listedAs.get(each.id),
    };
  }

  /** `GET /mandate/{id}/transactions`. */
  function mandateTransactions(mandateId: string): Answer {
    if (!mandates.has(mandateId)) return error(404, 'not_found');
    const rows: unknown[] = [...transactions.values()].filter((each) => each.mandateId === mandateId).map(listRow);
    return ok([...rows, ...listedAlso]);
  }

  function payment(paymentId: string): Answer {
    const found = payments.get(paymentId);
    if (found === undefined) return error(404, 'not_found');
    return ok({ message: { Data: { PaymentId: paymentId, ...found } }, signedMessage: 'stub' });
  }

  function nameCheck(body: Json): Answer {
    if (typeof body.iban !== 'string') return error(400, 'invalid_argument');
    const fixture = nameChecks[body.iban] ?? 'none';
    if (fixture === 'none') return { status: 204 };
    return ok({
      result: fixture.result,
      beneficiaryName: fixture.beneficiaryName,
      inputBeneficiaryName: body.beneficiaryName,
      accountStatus: fixture.accountStatus,
      requestId: next('req'),
    });
  }

  /** `GET /consent/payment/list` and `GET /consent/payment/{id}`. */
  function consentRead(which: string, search: URLSearchParams): Answer {
    if (which === 'list') {
      const reference = search.get('externalReference') ?? '';
      return ok(
        [...consents.values()]
          .filter((each) => requests.get(each.paymentRequestId)?.merchantReference === reference)
          .map(consentAnswer),
      );
    }
    const found = consents.get(which);
    return found === undefined ? error(404, 'not_found') : ok(consentAnswer(found));
  }

  /** The handler for an authorised call, by method and path; undefined for none. */
  function route(method: string, path: string, search: URLSearchParams, body: Json): Answer | undefined {
    const [, first = '', second = '', third = ''] = path.split('/').map(decodeURIComponent);
    switch (`${method} /${first}/${second}`) {
      case 'POST /payment-requests/':
        return createPaymentRequest(body);
      case 'POST /mandate/schedule':
        return schedule(body);
      case 'POST /verifications/beneficiary':
        return nameCheck(body);
      case 'GET /consent/payment':
        return consentRead(third, search);
      default:
        if (method === 'GET' && first === 'payments') return payment(second);
        if (method === 'GET' && first === 'mandate' && third === 'transactions') return mandateTransactions(second);
        if (method === 'GET' && first === 'payment-requests' && third === 'reconciliation')
          return reconciliation(second);
        return undefined;
    }
  }

  /** Spare's checks on a call that isn't the session's or the key set's: tenant, bearer, signature. */
  function answer(method: string, url: URL, headers: Headers, text: string): Answer {
    if (method === 'POST' && url.pathname === '/auth/api-keys/sessions') return newSession(headers);
    if (method === 'POST' && url.pathname === '/auth/api-keys/sessions/refresh') return refreshSession(headers);
    if (method === 'GET' && url.pathname === '/webhook/jwks') return jwks();
    if (headers.get('x-tenant') !== 'UAE') return error(400, 'invalid_argument');
    const bearer = /^Bearer (.+)$/.exec(headers.get('authorization') ?? '')?.[1] ?? '';
    const until = bearers.get(bearer);
    if (until === undefined || nowMs() >= until) return error(401, 'unauthenticated');
    const body = (text === '' ? {} : JSON.parse(text)) as Json;
    const signed = ['/payment-requests', '/mandate/schedule'].includes(url.pathname) && method === 'POST';
    if (signed && !signatureHolds(headers, body)) return error(403, 'permission_denied');
    return route(method, url.pathname, url.searchParams, body) ?? error(404, 'not_found');
  }

  const respond = ({ status, body }: Answer): Response =>
    body === undefined
      ? new Response(null, { status })
      : new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  /** A promise that ends only when the caller gives up on it, as a call to a Spare that never answers. */
  const hang = (signal: AbortSignal | null | undefined): Promise<Response> =>
    new Promise((_, reject) => {
      signal?.addEventListener('abort', () => {
        reject(signal.reason as Error);
      });
    });

  const fetch: SpareFetch = async (url, init) => {
    await Promise.resolve();
    const target = new URL(url);
    if (target.origin !== STUB_API) throw new TypeError('fetch failed: not the stub');
    const method = init.method ?? 'GET';
    const text = typeof init.body === 'string' ? init.body : '';
    calls.push({ method, path: target.pathname, body: text });
    const at = failures.findIndex((each) => target.pathname.startsWith(each.path));
    const failure = at === -1 ? undefined : failures.splice(at, 1)[0]?.failure;
    if (failure === 'hang') return hang(init.signal);
    if (failure === 'network') throw new TypeError('fetch failed');
    if (typeof failure === 'object') return respond(error(failure.status, failure.code));
    const answered = respond(answer(method, target, new Headers(init.headers), text));
    if (failure === 'lose_answer') throw new TypeError('fetch failed: the answer was lost');
    return answered;
  };

  /**
   * A compact ES256 JWT of the header and claims given (claims as text are signed as they are, JSON or not),
   * signed with `key`: the stub's webhook key unless named.
   */
  const signToken = (header: Json, claims: Json | string, key: KeyObject = webhookKey.privateKey): string => {
    const claimsPart = typeof claims === 'string' ? Buffer.from(claims, 'utf8').toString('base64url') : b64(claims);
    const input = `${b64(header)}.${claimsPart}`;
    const signature = sign('sha256', Buffer.from(input, 'utf8'), { key, dsaEncoding: 'ieee-p1363' });
    return `${input}.${signature.toString('base64url')}`;
  };

  return {
    fetch,
    calls,
    counts,
    signToken,
    get webhookKid() {
      return webhookKid;
    },
    /** Spare moves to a new webhook key: the old `kid` is gone from its key set. */
    rotateWebhookKey() {
      webhookKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      webhookKid = next('kid');
    },
    /** The next call whose path starts with `path` (any, by default) fails as named. */
    failNext(failure: StubFailure, path = '/') {
      failures.push({ failure, path });
    },
    /** The claims and headers a webhook about `event` carries, signed now: tests change them to forge one. */
    webhookClaims(event: {
      readonly type: string;
      readonly consentId?: string;
      readonly mandateTransactionId?: string;
    }) {
      const id = next('evt');
      const iat = Math.floor(nowMs() / 1000);
      return {
        iss: STUB_ISSUER,
        sub: 'webhook:event',
        aud: STUB_CLIENT,
        jti: id,
        iat,
        exp: iat + 300,
        event: {
          id,
          type: event.type,
          version: 'v1.0',
          occurredAt: clock.now().toISOString(),
          product: 'payments',
          tenant: 'UAE',
          clientId: STUB_CLIENT,
          resource: { type: 'consent', id: event.consentId },
          correlation: {
            paymentRequestId: 'pr_any',
            consentId: event.consentId,
            mandateTransactionId: event.mandateTransactionId,
          },
          data: { status: 'Authorized' },
        },
      };
    },
    /** A webhook as Spare delivers it: the JWT as the body, and its headers. */
    deliver(claims: Json, header: Json = { alg: 'ES256', typ: 'JWT', kid: webhookKid }) {
      return {
        body: Buffer.from(signToken(header, claims), 'utf8'),
        headers: {
          'content-type': 'application/jose',
          'x-spare-webhook-id': String(claims.jti),
          'x-spare-webhook-attempt': '1',
        },
      };
    },
    bank: {
      /** The business approves the payment request at its bank: a consent (and its mandate, unless held back). */
      approve(
        paymentRequestId: string,
        options: {
          readonly status?: string;
          readonly debtorName?: string;
          readonly debtorIdentification?: string;
          readonly withMandate?: boolean;
          readonly expiresAt?: string | null;
        } = {},
      ): string {
        const consentId = next('con');
        consents.set(consentId, {
          consentId,
          paymentRequestId,
          status: options.status ?? 'Authorized',
          debtorAccount: {
            schemeName: 'IBAN',
            identification: options.debtorIdentification ?? 'AE460090000000123456789',
            ...(options.debtorName !== '' && { name: options.debtorName ?? 'Jasmine Trading LLC' }),
          },
          expiresAt: options.expiresAt === undefined ? '2027-10-01T00:00:00.000Z' : options.expiresAt,
        });
        if (options.withMandate ?? true) this.mandate(consentId);
        return consentId;
      },
      /** Spare makes the consent's mandate (when one was held back at approval). */
      mandate(consentId: string): string {
        const id = next('mdt');
        mandates.set(id, { id, consentId });
        return id;
      },
      /** The consent moves, as the bank or the payer moves it. */
      setConsent(consentId: string, status: string) {
        const consent = consents.get(consentId);
        if (consent === undefined) throw new Error('no such consent at the stub');
        consent.status = status;
      },
      /** A transaction moves before its payment exists. */
      setTransaction(transactionId: string, status: string) {
        const transaction = transactions.get(transactionId);
        if (transaction === undefined) throw new Error('no such transaction at the stub');
        transaction.status = status;
      },
      /** Spare records the transaction's payment, as the bank answered it. */
      settle(transactionId: string, answer: StubPayment): string {
        const transaction = transactions.get(transactionId);
        if (transaction === undefined) throw new Error('no such transaction at the stub');
        transaction.paymentId ??= next('pay');
        transaction.status = 'COMPLETED';
        payments.set(transaction.paymentId, answer);
        return transaction.paymentId;
      },
      /** A transaction's row as its mandate's list gives it. */
      listRow(transactionId: string): Json {
        const transaction = transactions.get(transactionId);
        if (transaction === undefined) throw new Error('no such transaction at the stub');
        return listRow(transaction);
      },
      /** A transaction's list row gives these fields as set (not yet approved, a date-time on another reading). */
      setListed(transactionId: string, fields: Json) {
        listedAs.set(transactionId, fields);
      },
      /** A row every mandate's transaction list also gives, whatever it holds. */
      listAlso(row: unknown) {
        listedAlso.push(row);
      },
      /** The transactions scheduled at the stub, in order: what a test counts to prove nothing was sent twice. */
      transactions: () => [...transactions.values()].map(({ id, amountMinor }) => ({ id, amountMinor })),
    },
  };
}

export type SpareStub = ReturnType<typeof createSpareStub>;
