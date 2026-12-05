import * as NodeCryptoLayer from "@effect/platform-node/NodeCrypto";
import { describe, expect, it } from "@effect/vitest";
import { PgDialect } from "drizzle-orm/pg-core";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

import * as RelayDb from "../db.ts";
import { relayConnectApiKeys } from "../persistence/schema.ts";
import * as ConnectApiKeys from "./ConnectApiKeys.ts";

const provideDb = (fakeDb: unknown) =>
  Effect.provide(
    ConnectApiKeys.layer.pipe(
      Layer.provide(NodeCryptoLayer.layer),
      Layer.provide(Layer.succeed(RelayDb.RelayDb, fakeDb as RelayDb.RelayDb["Service"])),
    ),
  );

const selectReturning = (rows: ReadonlyArray<unknown>) => ({
  select: () => ({
    from: (table: unknown) => {
      expect(table).toBe(relayConnectApiKeys);
      return { where: () => ({ limit: () => Effect.succeed(rows) }) };
    },
  }),
});

describe("ConnectApiKeys", () => {
  it.effect("returns the key once and stores only its hash", () => {
    const inserted: Array<Record<string, unknown>> = [];
    const fakeDb = {
      ...selectReturning([]),
      insert: (table: unknown) => {
        expect(table).toBe(relayConnectApiKeys);
        return {
          values: (values: Record<string, unknown>) => {
            inserted.push(values);
            return Effect.void;
          },
        };
      },
    };

    return Effect.gen(function* () {
      const keys = yield* ConnectApiKeys.ConnectApiKeys;
      const created = yield* keys.create({ userId: "user-1", label: "devcontainer" });

      expect(created.apiKey).toMatch(/^t3ck_[0-9a-f]{32}_[0-9a-f]{96}$/);
      expect(created.apiKey.split("_")[1]).toBe(created.key.keyId);
      expect(created.key).toMatchObject({ label: "devcontainer", lastUsedAt: null });
      expect(inserted).toHaveLength(1);
      expect(inserted[0]).toMatchObject({
        keyId: created.key.keyId,
        userId: "user-1",
        label: "devcontainer",
        revokedAt: null,
      });
      expect(inserted[0]?.keyHash).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(JSON.stringify(inserted)).not.toContain(created.apiKey.split("_")[2]);
    }).pipe(provideDb(fakeDb));
  });

  it.effect("refuses a new key once the account has the maximum active keys", () => {
    const fakeDb = {
      ...selectReturning(
        Array.from({ length: ConnectApiKeys.MAX_ACTIVE_CONNECT_API_KEYS }, (_, index) => ({
          keyId: `key-${index}`,
        })),
      ),
      insert: () => {
        throw new Error("must not insert past the limit");
      },
    };

    return Effect.gen(function* () {
      const keys = yield* ConnectApiKeys.ConnectApiKeys;
      const error = yield* Effect.flip(keys.create({ userId: "user-1", label: "one too many" }));
      expect(error).toMatchObject({
        _tag: "ConnectApiKeyLimitExceeded",
        maxKeys: ConnectApiKeys.MAX_ACTIVE_CONNECT_API_KEYS,
      });
    }).pipe(provideDb(fakeDb));
  });

  it.effect("authenticates only active keys whose account is not being deleted", () => {
    const conditions: Array<unknown> = [];
    const fakeDb = {
      update: (table: unknown) => {
        expect(table).toBe(relayConnectApiKeys);
        return {
          set: (values: Record<string, unknown>) => {
            expect(values.lastUsedAt).toEqual(expect.any(String));
            return {
              where: (condition: unknown) => {
                conditions.push(condition);
                return {
                  returning: () =>
                    Effect.succeed(
                      conditions.length === 1 ? [{ keyId: "key-1", userId: "user-1" }] : [],
                    ),
                };
              },
            };
          },
        };
      },
    };

    return Effect.gen(function* () {
      const keys = yield* ConnectApiKeys.ConnectApiKeys;
      expect(yield* keys.authenticate("t3ck_key-1_secret")).toEqual(
        Option.some({ keyId: "key-1", userId: "user-1" }),
      );
      expect(yield* keys.authenticate("t3ck_key-1_other")).toEqual(Option.none());

      const query = new PgDialect().sqlToQuery(conditions[0] as never);
      expect(query.sql).toContain('"relay_connect_api_keys"."key_hash" = $1');
      expect(query.sql).toContain('"relay_connect_api_keys"."revoked_at" is null');
      expect(query.sql).toContain("not exists");
      expect(query.sql).toContain('"relay_account_deletions"."user_id"');
      expect(query.params[0]).not.toContain("secret");
    }).pipe(provideDb(fakeDb));
  });

  it.effect("revokes only the owner's active key", () => {
    const conditions: Array<unknown> = [];
    const fakeDb = {
      update: () => ({
        set: () => ({
          where: (condition: unknown) => {
            conditions.push(condition);
            return { returning: () => Effect.succeed([]) };
          },
        }),
      }),
    };

    return Effect.gen(function* () {
      const keys = yield* ConnectApiKeys.ConnectApiKeys;
      expect(yield* keys.revoke({ userId: "user-2", keyId: "key-1" })).toBe(false);
      const query = new PgDialect().sqlToQuery(conditions[0] as never);
      expect(query.sql).toContain('"relay_connect_api_keys"."key_id" = $1');
      expect(query.sql).toContain('"relay_connect_api_keys"."user_id" = $2');
      expect(query.sql).toContain('"relay_connect_api_keys"."revoked_at" is null');
      expect(query.params).toEqual(["key-1", "user-2"]);
    }).pipe(provideDb(fakeDb));
  });
});
