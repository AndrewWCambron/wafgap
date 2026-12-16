-- M6: when notify last posted this finding's exposure to Slack. Null: not posted for the current
-- exposure (never, or the finding stopped being exposed since). Read with the finding by id
-- and by the sweep (which already uses findings_verdict_idx), so no new index.
alter table findings add column slack_notified_at timestamptz;
