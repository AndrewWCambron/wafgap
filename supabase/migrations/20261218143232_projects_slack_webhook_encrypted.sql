-- Slack webhook URLs encrypted at rest (DECISIONS #53, THREAT_MODEL T7). Same cipher as the
-- Cloudflare token, bound to { purpose: 'slack-webhook', projectId }: the API encrypts on save,
-- only the worker decrypts, right before posting. Existing plaintext URLs are dropped, not
-- migrated (SQL can't call KMS); their owners see Slack as not configured and paste it again.
alter table projects
  drop column slack_webhook_url,
  add column slack_webhook_ciphertext bytea,
  add column slack_webhook_key_id     text,
  add constraint projects_slack_webhook_pair
    check ((slack_webhook_ciphertext is null) = (slack_webhook_key_id is null));
