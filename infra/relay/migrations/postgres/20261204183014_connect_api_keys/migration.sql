CREATE TABLE "relay_connect_api_keys" (
	"key_id" varchar(64) PRIMARY KEY,
	"user_id" varchar(255) NOT NULL,
	"label" varchar(191) NOT NULL,
	"key_hash" varchar(191) NOT NULL,
	"created_at" varchar(64) NOT NULL,
	"last_used_at" varchar(64),
	"revoked_at" varchar(64)
);
--> statement-breakpoint
CREATE UNIQUE INDEX "idx_relay_connect_api_keys_hash" ON "relay_connect_api_keys" ("key_hash");--> statement-breakpoint
CREATE INDEX "idx_relay_connect_api_keys_user" ON "relay_connect_api_keys" ("user_id","revoked_at");