-- Provider-neutral names before the M3 API fixes them in packages/shared (DECISIONS #29).
-- Cloudflare stays the only provider. cf_zone_id is kept: it is real Cloudflare configuration,
-- and a second provider will bring its own config columns (and relax cf_zone_id's NOT NULL).

-- Which WAF a project reads from. Backfill, then no default: every insert must say.
alter table projects add column provider text not null default 'cloudflare'
  constraint projects_provider_check check (provider in ('cloudflare'));
alter table projects alter column provider drop default;

-- The encrypted WAF API credential (KMS envelope; plaintext never stored). Was cf_token_*.
alter table projects rename column cf_token_ciphertext to credential_ciphertext;
alter table projects rename column cf_token_key_id to credential_key_id;

-- The provider's per-request id (Cloudflare: Ray ID). Dedupe stays on
-- (project_id, request_id, match_index): one request can match several WAF rules.
alter table attack_events rename column ray_id to request_id;
alter table attack_events rename constraint attack_events_project_id_ray_id_match_index_key
  to attack_events_project_id_request_id_match_index_key;
