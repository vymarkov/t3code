import * as Context from "effect/Context";
import * as Digest from "effect/crypto/Digest";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { and, desc, eq, isNull, notExists } from "drizzle-orm";
import { QueryBuilder } from "drizzle-orm/pg-core";
import {
  RELAY_CONNECT_API_KEY_PREFIX,
  type RelayConnectApiKeyRecord,
} from "@t3tools/contracts/relay";

import * as RelayDb from "../db.ts";
import { relayAccountDeletions, relayConnectApiKeys } from "../persistence/schema.ts";

export const MAX_ACTIVE_CONNECT_API_KEYS = 50;

export class ConnectApiKeyPersistenceError extends Schema.TaggedError<ConnectApiKeyPersistenceError>()(
  "ConnectApiKeyPersistenceError",
  {
    stage: Schema.Literals([
      "generate-key",
      "hash-key",
      "count-keys",
      "insert-key",
      "list-keys",
      "revoke-key",
      "lookup-key",
    ]),
    cause: Schema.Defect(),
  },
) {
  override get message(): string {
    return `T3 Connect API key persistence failed during '${this.stage}'`;
  }
}

export class ConnectApiKeyLimitExceeded extends Schema.TaggedError<ConnectApiKeyLimitExceeded>()(
  "ConnectApiKeyLimitExceeded",
  { maxKeys: Schema.Number },
) {}

export interface ConnectApiKeyPrincipal {
  readonly keyId: string;
  readonly userId: string;
}

export class ConnectApiKeys extends Context.Service<
  ConnectApiKeys,
  {
    readonly create: (input: {
      readonly userId: string;
      readonly label: string;
    }) => Effect.Effect<
      { readonly key: RelayConnectApiKeyRecord; readonly apiKey: string },
      ConnectApiKeyPersistenceError | ConnectApiKeyLimitExceeded
    >;
    readonly list: (input: {
      readonly userId: string;
    }) => Effect.Effect<ReadonlyArray<RelayConnectApiKeyRecord>, ConnectApiKeyPersistenceError>;
    readonly revoke: (input: {
      readonly userId: string;
      readonly keyId: string;
    }) => Effect.Effect<boolean, ConnectApiKeyPersistenceError>;
    /** Resolves an active key to its owner and records the use. */
    readonly authenticate: (
      apiKey: string,
    ) => Effect.Effect<Option.Option<ConnectApiKeyPrincipal>, ConnectApiKeyPersistenceError>;
  }
>()("t3code-relay/auth/ConnectApiKeys") {}

const persistenceError = (stage: ConnectApiKeyPersistenceError["stage"]) => (cause: unknown) =>
  new ConnectApiKeyPersistenceError({ stage, cause });

const make = Effect.gen(function* () {
  const db = yield* RelayDb.RelayDb;
  const random = yield* SecureRandom.SecureRandom;
  const digest = yield* Digest.Digest;
  const hashKey = (apiKey: string) =>
    digest
      .digest(Digest.sha256, new TextEncoder().encode(apiKey))
      .pipe(Effect.map(Base64Url.encode), Effect.mapError(persistenceError("hash-key")));
  const randomHex = (segments: number) =>
    Effect.map(Effect.all(Array.from({ length: segments }, () => random.uuidV4())), (values) =>
      values.join("").replaceAll("-", ""),
    );

  return ConnectApiKeys.of({
    create: Effect.fn("relay.connect_api_keys.create")(function* (input) {
      const active = yield* db
        .select({ keyId: relayConnectApiKeys.keyId })
        .from(relayConnectApiKeys)
        .where(
          and(eq(relayConnectApiKeys.userId, input.userId), isNull(relayConnectApiKeys.revokedAt)),
        )
        .limit(MAX_ACTIVE_CONNECT_API_KEYS)
        .pipe(Effect.mapError(persistenceError("count-keys")));
      if (active.length >= MAX_ACTIVE_CONNECT_API_KEYS) {
        return yield* new ConnectApiKeyLimitExceeded({ maxKeys: MAX_ACTIVE_CONNECT_API_KEYS });
      }
      const keyId = yield* randomHex(1).pipe(Effect.mapError(persistenceError("generate-key")));
      const secret = yield* randomHex(3).pipe(Effect.mapError(persistenceError("generate-key")));
      const apiKey = `${RELAY_CONNECT_API_KEY_PREFIX}${keyId}_${secret}`;
      const keyHash = yield* hashKey(apiKey);
      const createdAt = DateTime.formatIso(yield* DateTime.now);
      yield* db
        .insert(relayConnectApiKeys)
        .values({
          keyId,
          userId: input.userId,
          label: input.label,
          keyHash,
          createdAt,
          lastUsedAt: null,
          revokedAt: null,
        })
        .pipe(Effect.mapError(persistenceError("insert-key")));
      return {
        key: { keyId, label: input.label, createdAt, lastUsedAt: null },
        apiKey,
      };
    }),

    list: Effect.fn("relay.connect_api_keys.list")(function* (input) {
      return yield* db
        .select({
          keyId: relayConnectApiKeys.keyId,
          label: relayConnectApiKeys.label,
          createdAt: relayConnectApiKeys.createdAt,
          lastUsedAt: relayConnectApiKeys.lastUsedAt,
        })
        .from(relayConnectApiKeys)
        .where(
          and(eq(relayConnectApiKeys.userId, input.userId), isNull(relayConnectApiKeys.revokedAt)),
        )
        .orderBy(desc(relayConnectApiKeys.createdAt))
        .pipe(Effect.mapError(persistenceError("list-keys")));
    }),

    revoke: Effect.fn("relay.connect_api_keys.revoke")(function* (input) {
      const revokedAt = DateTime.formatIso(yield* DateTime.now);
      const rows = yield* db
        .update(relayConnectApiKeys)
        .set({ revokedAt })
        .where(
          and(
            eq(relayConnectApiKeys.keyId, input.keyId),
            eq(relayConnectApiKeys.userId, input.userId),
            isNull(relayConnectApiKeys.revokedAt),
          ),
        )
        .returning({ keyId: relayConnectApiKeys.keyId })
        .pipe(Effect.mapError(persistenceError("revoke-key")));
      return rows.length > 0;
    }),

    authenticate: Effect.fn("relay.connect_api_keys.authenticate")(function* (apiKey) {
      const keyHash = yield* hashKey(apiKey);
      const lastUsedAt = DateTime.formatIso(yield* DateTime.now);
      // Only link requests accept a key, so recording each use stays low-volume.
      // A key skips Clerk, so it must stop working as soon as its account's deletion is requested.
      const rows = yield* db
        .update(relayConnectApiKeys)
        .set({ lastUsedAt })
        .where(
          and(
            eq(relayConnectApiKeys.keyHash, keyHash),
            isNull(relayConnectApiKeys.revokedAt),
            notExists(
              new QueryBuilder()
                .select({ userId: relayAccountDeletions.userId })
                .from(relayAccountDeletions)
                .where(eq(relayAccountDeletions.userId, relayConnectApiKeys.userId)),
            ),
          ),
        )
        .returning({ keyId: relayConnectApiKeys.keyId, userId: relayConnectApiKeys.userId })
        .pipe(Effect.mapError(persistenceError("lookup-key")));
      const row = rows[0];
      return row ? Option.some({ keyId: row.keyId, userId: row.userId }) : Option.none();
    }),
  });
});

export const layer = Layer.effect(ConnectApiKeys, make);
