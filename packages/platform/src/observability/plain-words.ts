// Decision 29 (partner, S127): every warning and error says in plain English
// what happened, what broke and what happens next. The logger adds these words
// to each warn and error line as `says`, and takes only the events listed here
// at those levels, so a new failure can't ship without its words, and an
// alert can show the words rather than the event code.

/** Each a short whole sentence or two, for a reader who doesn't know the code. */
export interface PlainWords {
  readonly happened: string;
  readonly broke: string;
  readonly next: string;
}

export const PLAIN_WORDS = {
  'activity.places_stale': {
    happened: 'The API started with a place file more than 45 days old.',
    broke:
      'Activity rows still get a country and city, but places from newer internet addresses may be missing or wrong.',
    next: 'Check the monthly place file refresh ran, open its branch as a pull request and merge it.',
  },
  'activity.person_exports_day_spent': {
    happened: 'A person asked for more downloads of their own activity log than the 20 a day allowed.',
    broke: 'Those downloads were refused and nothing was recorded; their other downloads and everyone else are fine.',
    next: 'Nothing if rare. If one person keeps at it, look at whether the account is being misused.',
  },
  'console.browser_error': {
    happened: "The console failed in a person's browser and sent the error here.",
    broke: 'That screen may not have shown or done what they asked; the server is fine.',
    next: 'If it repeats, a developer should read the message and page on these lines.',
  },
  'console.browser_error_anonymous': {
    happened: 'The console failed in the browser of someone not signed in, and sent the error here.',
    broke: 'A page before signing in, such as the sign-in page, may not have worked; the server is fine.',
    next: 'If many come, a developer should read them. Anyone can send these, so they may be forged.',
  },
  'mcp.protocol_refused': {
    happened: "The MCP protocol layer refused an agent's MCP request, or failed outside a tool's call.",
    broke: 'That one MCP request got a protocol error, not an answer; nothing was changed and other calls are fine.',
    next: 'Nothing for one. If many come from one client, read its version on its request lines and tell its builder.',
  },
  'load.stageg_refused': {
    happened: 'A load test job refused to start, before it changed anything.',
    broke:
      'That step of the load test did not run. Usually its database is not a marked throwaway copy, or its request is wrong.',
    next: 'Read the reason on the line, then fix the copy, its mark or the request and run the step again.',
  },
  'jobs.not_leading': {
    happened: 'This copy of the API has gone too long without the right to run the background jobs.',
    broke: 'Unless another copy has it, the tamper checks, payment hand-offs and sweeps are not running.',
    next: 'Check the database answers and its job lease row: a row changed or deleted may be tampering. See the runbook.',
  },
  'jobs.lease_lost': {
    happened: 'This copy of the API stopped being the one running the background jobs.',
    broke: 'Its jobs were stopped part way; each picks up where it was once a copy leads again.',
    next: 'Nothing, if another copy took over or it comes back within minutes. If not, check the database.',
  },
  'jobs.lease_taken_early': {
    happened: 'The right to run the background jobs was taken from this copy before its time ran out.',
    broke: 'Its jobs stopped. No copy can take it that early, so the job lease row was likely changed outside the app.',
    next: 'Treat it as tampering: check who changed the job lease row. See the runbook.',
  },
  'jobs.lease_renew_failed': {
    happened: 'The database did not answer when this copy tried to keep the right to run the background jobs.',
    broke: 'Nothing yet. If this goes on for a minute, this copy stops its jobs until it can reach the database.',
    next: 'It tries again in 20 seconds. If this repeats, check the database.',
  },
  'jobs.lease_release_failed': {
    happened: 'A copy of the API stopping could not give up the right to run the background jobs.',
    broke: 'The next copy waits up to a minute more before its jobs begin.',
    next: 'Nothing: it ends by itself. If this repeats, check the database.',
  },
  'org_work.unmarked': {
    happened: 'An organisation had work due for a background job with no mark saying so, or a mark saying too late.',
    broke: 'The job it names skipped that work since then (up to an hour); it is due again now.',
    next: 'The mark is now right. One after a release is older work; more means a write misses its mark.',
  },
  'org_work.hold_mark_skipped': {
    happened: 'An integrity hold was set, but marking its history check as work to do failed or waited too long.',
    broke: 'Nothing: the hold stands. Its history check waits for the hourly check to mark it (up to an hour).',
    next: 'Nothing to do. If this repeats, check the database for long-held locks.',
  },
  'org_work.rediscovery_failed': {
    happened: 'The hourly check of which organisations have work could not finish for this organisation, or at all.',
    broke: 'A mark lost since the last check stays lost until the next, and its work waits until then.',
    next: 'It runs again within the hour. If this repeats, check the database.',
  },
  'org_work.marks_unread': {
    happened: 'A background job could not read which organisations its marks say have work.',
    broke: 'Those organisations wait for its next run, or for its pass over every organisation, which goes on anyway.',
    next: 'It reads them again next run. If this repeats, check the database.',
  },
  'org_work.settle_failed': {
    happened: 'After a background job visited an organisation, its mark of work to do could not be brought up to date.',
    broke: 'Nothing: the mark stands as it was, so that organisation is only visited again on the next run.',
    next: 'Nothing if it passes. If this repeats, check the database.',
  },
  'job.stalled': {
    happened: 'A background job has been running far longer than it ever should.',
    broke: 'While it hangs, that job does none of its work, such as payments, checks or sweeps; the rest go on.',
    next: 'The line names the job. A restart frees it; if it comes back, a developer should read why.',
  },
  'job.skipping_runs': {
    happened: 'A background job has failed to do anything on three runs in a row.',
    broke: 'Its work waits: emails, sign-in records or second-factor resets, as the line names.',
    next: 'It keeps trying by itself. Read the run failed lines beside it, then check the login service and email.',
  },
  'mandate_carry.failed': {
    happened: "Carrying a mandate's remaining waiting requests onto its new version failed.",
    broke: 'Those requests stay on the old version, so none of them can be approved or paid yet.',
    next: 'It is tried again in about 5 minutes. If it keeps failing, a developer should read the error.',
  },
  'mandate_carry.run_failed': {
    happened:
      'The list of organisations could not be read, so no waiting requests were carried to a new mandate version.',
    broke: 'Requests left to carry stay on the old version for now.',
    next: 'It is tried again in about 5 minutes. If it keeps failing, check the database.',
  },
  'access_log.write_failed': {
    happened: "A request's activity-log row could not be saved.",
    broke:
      "That one request is missing from its organisation's activity log, this line naming who made it; the request itself went through.",
    next: 'Nothing to do if it is rare. If it repeats, the database is failing: check its health.',
  },
  'access_log_seal_check.failed': {
    happened: "An organisation's activity log seals could not be checked this run.",
    broke:
      'A change to its sealed days would not be caught until the next run, 30 minutes later; nothing else is affected.',
    next: 'Nothing to do if it is rare. If it repeats, check the database and the audit chain.',
  },
  'access_log_seal_check.run_failed': {
    happened: 'A run of the activity log seal check stopped early on an error.',
    broke: 'Sealed days are not checked until the next run, 30 minutes later.',
    next: 'Nothing to do if it is rare. If it repeats, a developer should find the cause in the log.',
  },
  'access_log_seal.failed': {
    happened: "An organisation's activity log day could not be sealed this run.",
    broke: 'That day stays unsealed for now, so a change to it would not yet be caught; nothing else is affected.',
    next: 'Nothing to do if it is rare: the next run, 15 minutes later, tries again. If it repeats, check the audit chain and the database.',
  },
  'access_log_seal.moved': {
    happened: "An organisation's activity log day changed while it was being sealed.",
    broke:
      'That day and every later one stay unsealed. A closed day never changes: a server clock is far off, or this is tampering.',
    next: "Check the servers' clocks and the database for changes made outside the app.",
  },
  'access_log_seal.run_failed': {
    happened: 'A run of the daily activity log seal stopped early on an error.',
    broke: 'Days waiting to be sealed stay unsealed until the next run, 15 minutes later.',
    next: 'Nothing to do if it is rare. If it repeats, a developer should find the cause in the log.',
  },
  'person_log_seal.failed': {
    happened: "A run of the daily seal of people's own activity log stopped early on an error.",
    broke: 'Days waiting to be sealed stay unsealed until the next run, 15 minutes later.',
    next: 'Nothing to do if it is rare. If it repeats, check the platform audit chain and the database.',
  },
  'person_log_seal.moved': {
    happened: "A day of people's own activity log changed while it was being sealed.",
    broke:
      'That day and every later one stay unsealed. A closed day never changes: a server clock is far off, or this is tampering.',
    next: "Check the servers' clocks and the database for changes made outside the app.",
  },
  'person_log_seal_check.failed': {
    happened: "The seals of people's own activity log could not be checked this run.",
    broke:
      'A change to its sealed days would not be caught until the next run, 30 minutes later; nothing else is affected.',
    next: 'Nothing to do if it is rare. If it repeats, check the database and the platform audit chain.',
  },
  'access_log.export_build_failed': {
    happened: "One month of an admin's background activity log download could not be made this time.",
    broke: 'That download is not ready yet; nothing else is affected.',
    next: 'Nothing to do: it is tried again within minutes, up to three times. If it keeps failing, check the download store.',
  },
  'access_log.export_failed': {
    happened: "An admin's background activity log download was given up after a month failed three times.",
    broke: 'That download will not be made; the admin was told by email to ask again.',
    next: 'Check the download store and the database are healthy, then let the admin ask again.',
  },
  'access_log.export_overdue': {
    happened: "An admin's background activity log download was still not made six days after it was asked.",
    broke: 'That download was given up so no file outlives its time; the admin was told by email to ask again.',
    next: 'Check the API ran its downloads (it may have been stopped or asleep), then let the admin ask again.',
  },
  'access_log.export_read_failed': {
    happened: "A part of an admin's background activity log download could not be read from the download store.",
    broke: 'That part was not sent; the admin was asked to try again. The file itself is unchanged.',
    next: 'Nothing to do if it is rare. If it repeats, check the download store is up and the API may read it.',
  },
  'access_log.export_run_failed': {
    happened: 'A run of the background activity log downloads stopped early on an error.',
    broke: 'Downloads waiting to be made are held up until the next run, a minute later.',
    next: 'Nothing to do if it is rare. If it repeats, a developer should find the cause in the log.',
  },
  'agent_key.refused': {
    happened:
      "An agent's key was turned away because the server no longer holds the security key version it was made with.",
    broke: 'That agent cannot act until this is fixed; nothing it asked for was done.',
    next: "Put the retired key version back in the app's settings, or give the agent a new key.",
  },
  'api.crashed': {
    happened: 'The API hit an error nothing caught and shut itself down.',
    broke: 'Requests in progress were cut off, and the API is down until it starts again.',
    next: 'Check the hosting platform has started it again. A developer should find the cause in the log.',
  },
  'api.database_unavailable': {
    happened: 'The API could not reach the database while starting.',
    broke: 'The API did not start, so no one can use the service through it.',
    next: 'Check the database is up and reachable, then start the API again.',
  },
  'api.listen_failed': {
    happened: 'The API could not open its network port while starting.',
    broke: 'The API did not start, so no one can use the service through it.',
    next: 'Check the port is free and the hosting settings are right, then start it again.',
  },
  'api.lock_wait_ran_out': {
    happened: 'A request waited too long for a record that other work was holding.',
    broke: 'That request was told busy and to send it again; sending it again cannot do it twice.',
    next: 'Nothing to do if rare. If it repeats, look for what is holding that record.',
  },
  'api.start_not_recorded': {
    happened: "The API could not record its own start in the platform's signed history.",
    broke: 'The API refused to start, so no one can use the service through it.',
    next: 'Check the database and the signing keys. If an integrity alarm came with it, treat it as possible tampering.',
  },
  'api.start_refused': {
    happened: 'The API refused to start because a setting, a key or the database login is wrong.',
    broke: 'The API did not start, so no one can use the service through it.',
    next: 'Fix the setting the log names, then start it again.',
  },
  'api.stop_failed': {
    happened: 'Something failed while the API was shutting down.',
    broke: 'The API stopped anyway; the last minute of security counts may not have been saved.',
    next: 'Nothing to do if it is rare. If it repeats, a developer should look at the cause.',
  },
  'api.stop_timed_out': {
    happened: 'The API took too long to shut down and was stopped by force.',
    broke: 'Requests still in progress were cut off, and recent security counts may not have been saved.',
    next: 'Nothing to do if it is rare. If it repeats, check whether the database is slow.',
  },
  'audit.anchor_check_crashed': {
    happened: 'The regular tamper check of the audit history hit an unexpected error.',
    broke: 'Some audit histories were not checked this time.',
    next: 'It runs again at the next check, a few minutes later. If it repeats, a developer should look at it.',
  },
  'audit.anchor_check_failed': {
    happened: 'The regular tamper check of the audit history could not finish, usually as the database was slow.',
    broke: 'Some audit histories went unchecked this time; the line says how many. Those on the last list are tried.',
    next: 'It is tried again at the next check. Three misses in a row raise the integrity alarm.',
  },
  'audit.anchor_check_unfinished': {
    happened: 'The tamper check of the audit history ran out of time before reaching every organisation.',
    broke: 'Nothing yet: the next check goes on from where this one stopped.',
    next: 'Nothing if it is rare. If it stays, see whether the database is slow.',
  },
  'audit.probe_unfinished': {
    happened: 'The tamper check ran out of time before checking every organisation.',
    broke: 'Those it missed went unchecked this time; nothing is held.',
    next: 'They go first next time. If it keeps happening, see whether the database is slow.',
  },
  'audit.anchor_check_behind': {
    happened: 'Tamper checks are working, but some organisations waited too long for their turn.',
    broke: 'Those audit histories are checked late, so a change goes unseen for longer. Nobody is held.',
    next: 'Add capacity: more check lanes with a bigger database pool, or more CPU for long histories.',
  },
  'audit.platform_chain_fast': {
    happened: 'The shared platform audit history grew past half of what a payment check reads between tamper checks.',
    broke: "Nothing yet. If it grows twice as fast, every organisation's payments wait for the next check.",
    next: 'Find who adds sign-outs, step-ups or own-log downloads so fast and block them.',
  },
  'audit.anchor_check_over_size': {
    happened: 'More organisations are listed than the tamper check is set to keep notes on.',
    broke: 'Nothing: all are still checked, those past the number in turn from a place in the list, more slowly.',
    next: 'Raise the number it keeps notes on, if there is memory for it, and restart.',
  },
  'audit.anchor_shard_not_held': {
    happened: "An organisation's audit anchor was to be kept while its part of the anchor store was out of memory.",
    broke: 'Nothing was kept, as it could not be compared. Its payments wait meanwhile.',
    next: 'Nothing: that part is read back when next needed. If it repeats, give the API memory.',
  },
  'audit.anchor_shards_churning': {
    happened: 'In the last hour the API read back more parts of the audit anchor store than there are.',
    broke: 'Nothing yet: anchors are compared as before, but the store is read far more and checks run slower.',
    next: 'Give the API more memory, so more of the store stays held.',
  },
  'audit.anchor_shards_past_budget': {
    happened: 'The audit anchors held stayed past what the API may hold, with nothing more it could let go.',
    broke: 'Nothing yet: what is held is in use or waiting to be written. Memory runs higher than planned.',
    next: 'If it keeps repeating, give the API more memory, or look at why writes to the anchor store are failing.',
  },
  'audit.anchor_shard_unreadable': {
    happened: 'A part of the audit anchor store could not be read back into memory whole.',
    broke: 'Payments wait for the organisations in that part alone. Nobody is held.',
    next: 'Tried again when next needed. If it repeats, read the reason: the store, memory, or playbook section H.',
  },
  'audit.anchor_store_near_memory': {
    happened: 'The audit anchors held have passed half of what a process of this size can read back after a restart.',
    broke: 'Nothing yet. If organisations double, a restart would make payments wait for every one of them.',
    next: 'Plan more memory for the process in good time: the line says how many there are, and the limit.',
  },
  'audit.anchor_store_beyond_memory': {
    happened:
      'The audit anchor store holds more than this process can keep in memory: a file too large, or too many organisations.',
    broke: 'After a start, payments wait for every organisation. Nobody is held.',
    next: 'Give the process a larger heap, as the line counts, then restart it. Nothing was tampered with.',
  },
  'audit.state_digest_near_memory': {
    happened: 'The record of signed records’ latest versions has passed half its memory.',
    broke: 'Nothing yet. If it fills, the organisation most past its share stops being held to it, checked as before.',
    next: 'Plan more memory for the process in good time: the line says how much is held.',
  },
  'audit.state_digest_chain_gave_way': {
    happened: 'The record of signed records’ latest versions, for one organisation or the platform, outgrew its share.',
    broke: 'Its payments or session ends, or all of it, are checked as before: tampering is found later.',
    next: 'Nothing waits. Give the process more memory in good time; it may come back once there is room.',
  },
  'audit.state_digest_snapshot_too_large': {
    happened: 'The hourly copy of the record of signed records’ latest versions was larger than a start may read.',
    broke: 'Nothing: it was not written, and a start reads the smaller files instead, more slowly.',
    next: 'Give the process more memory, so the copy fits again.',
  },
  'audit.state_digest_catch_up_failed': {
    happened: 'A walk to bring one organisation’s record of signed records’ latest versions up to date failed.',
    broke: 'That organisation’s payments wait until it is up to date. Others go on.',
    next: 'Nothing: it is tried again at its next turn. If it repeats, read the reason on the line.',
  },
  'audit.state_digest_store_failed': {
    happened: 'The record of each signed record’s latest version could not be read from or written to the store.',
    broke: 'Nothing yet: it is tried again each run. After a start, payments wait until it has been read once.',
    next: 'Nothing if it passes. If it repeats, check the anchor store as for the anchors: playbook section H.',
  },
  'audit.state_digest_store_failing': {
    happened: 'The record of each signed record’s latest version has failed to reach the anchor store for some time.',
    broke: 'After a start, payments wait for every organisation. Unwritten parts are kept in memory meanwhile.',
    next: 'Check the anchor store and the API’s access to it, as for the anchors: playbook section H.',
  },
  'audit.anchor_store_foreign': {
    happened: 'The store that keeps the audit anchors holds files the app would never have named.',
    broke: 'Nothing: those files were left unread and the check went on without them.',
    next: 'Find out who added them from the store logs. Only the API should be able to add files there.',
  },
  'audit.anchor_store_not_set': {
    happened: 'This API was started with no store named for the audit anchors.',
    broke: 'A copy running the jobs forgets every anchor at a restart; a web copy decides without the digest.',
    next: 'Run the apps hand deploy, which sets AGENTX_AUDIT_ANCHORS_URL: playbook section H.',
  },
  'audit.web_anchors_read_failed': {
    happened: 'A web copy of the API could not read the audit anchors or their digest just now.',
    broke: 'Its decisions go on with what it read before. Payments are not affected: they are checked at the hand-off.',
    next: 'Nothing if it passes: it tries again each minute. If it keeps failing, a lasting warning follows.',
  },
  'audit.web_anchors_read_failing': {
    happened: 'A web copy of the API has kept failing to read the audit anchors or their digest.',
    broke: 'Its decisions go on with today’s checks, without the digest. Payments are not affected.',
    next: 'Check the API identity’s anchors reader role on the anchors container, and that the foundation deploy has run.',
  },
  'audit.web_anchors_beyond_memory': {
    happened: 'A web copy of the API could not hold the audit anchors in memory.',
    broke: 'Its decisions go on with today’s checks, without the digest. Payments are not affected.',
    next: 'Give the API a larger heap, as the line counts, then restart it. Nothing was tampered with.',
  },
  'audit.witness_write_failed': {
    happened: 'This copy could not write the latest audit chain heads to the witness store just now.',
    broke: 'Nothing yet: they are kept and tried again in moments. A stop waiting on them may answer "retry".',
    next: 'Nothing if it passes. If it keeps failing, a lasting error follows: check the witness store on Azure.',
  },
  'audit.witness_write_failing': {
    happened: 'This copy has kept failing to write audit chain heads to the witness store.',
    broke:
      'Stops, approvals and other changes on this copy answer "saved but not yet confirmed; retry" until it works.',
    next: 'Check the witness store and this copy’s audit-witness role on it: playbook section H.',
  },
  'audit.witness_read_failed': {
    happened: 'This copy could not read the other copies’ audit chain heads from the witness store just now.',
    broke: 'Nothing yet: it holds what it read before and tries again soon.',
    next: 'Nothing if it passes. If it keeps failing, a lasting error follows.',
  },
  'audit.witness_read_failing': {
    happened: 'This copy has kept failing to read the other copies’ audit chain heads from the witness store.',
    broke: 'A chain cut back below a head another copy wrote may go unseen here. Payments wait for a fresh read.',
    next: 'Check the witness store and this copy’s audit-witness role on it: playbook section H.',
  },
  'audit.web_witness_read_failed': {
    happened: 'A web copy of the API could not read the other copies’ audit chain heads just now.',
    broke: 'Its decisions go on with the heads it read before. Payments are checked again at the hand-off.',
    next: 'Nothing if it passes: it tries again each minute. If it keeps failing, a lasting error follows.',
  },
  'audit.witness_unconfirmed': {
    happened: 'A change was saved, but its audit chain head did not reach the witness store in time.',
    broke: 'The person or agent was told to retry. The head is still queued and goes out as soon as the store answers.',
    next: 'Nothing if it is rare. If it repeats, check the witness store: a write failure line will say more.',
  },
  'audit.witness_store_not_set': {
    happened: 'This API was started with no witness store named for the audit chain heads.',
    broke: 'Copies cannot see each other’s chain heads, so a chain cut back below another copy’s write is missed.',
    next: 'Run the apps hand deploy, which sets AGENTX_AUDIT_WITNESS_URL: playbook section H.',
  },
  'audit.witness_head_unconfirmed': {
    happened: 'An audit chain head below the chain’s anchor could not yet be checked against the chain.',
    broke: 'That organisation’s chain is anchored no more, and its payments wait, until the head is checked.',
    next: 'Nothing if it clears at the next check. If it repeats, check the database and the anchor check’s lines.',
  },
  'audit.witness_clock_skew': {
    happened: 'A copy of the API has a clock more than five minutes off the witness store’s.',
    broke: 'Nothing: the copy names its files by the store’s time, not its own clock.',
    next: 'Check the time sync of the host the copy runs on. On Container Apps the clock is the host’s.',
  },
  'audit.witness_snapshot_skipped': {
    happened: 'The jobs copy skipped its hourly witness snapshot: it has not read the witness store whole lately.',
    broke: 'Nothing: a restart reads further back instead. A snapshot now could miss a recent stop.',
    next: 'Nothing if reads recover. Else see the witness read failure lines.',
  },
  'audit.witness_rebase_needed': {
    happened: 'A starting copy did not re-read witness state older than a day: a set-aside writer, or set-aside flood.',
    broke: 'A stop older than a day may not be held by this copy, so a cut chain could pass here.',
    next: 'Every time: rebase each chain the incident touched, playbook section H step 5.',
  },
  'audit.witness_beyond_memory': {
    happened: 'This copy had more audit chain heads than its memory allows, and let the oldest go.',
    broke: 'The chain named is anchored no more and its payments wait: a head let go cannot be checked.',
    next: 'Give the API more memory, then rebase that chain: playbook section H.',
  },
  'audit.anchor_store_write_refused': {
    happened: 'An API copy that only reads the audit anchors tried to write a file to their store.',
    broke: 'Nothing: the write was refused before it left the process, and the store is unchanged.',
    next: 'This is a bug in the API: report it with this line. Only the copy that runs the jobs writes anchors.',
  },
  'audit.anchor_store_read_failed': {
    happened:
      'A regular read of the store that keeps the audit anchors failed, after it had been read fine since the start.',
    broke: 'Nothing yet: the tamper check went on with the anchors already in memory.',
    next: 'It is tried again at the next check. If it keeps repeating, look at the store on Azure.',
  },
  'audit.anchor_store_read_failing': {
    happened: 'For some time the API has not been able to read the store that keeps the audit anchors.',
    broke: 'Nothing yet, payments go on from memory. But the next restart would make every organisation wait.',
    next: 'Look at the store on Azure before the next restart or release: playbook section H.',
  },
  'audit.anchor_store_unreadable': {
    happened: 'After a start, the API could not read the store of audit anchors, or a key to check them was missing.',
    broke: 'Payments wait for every organisation, with nothing to compare them with. Agent decisions go on.',
    next: 'Tried again at each check; payments resume alone. Look at the store and the key: playbook section H.',
  },
  'audit.anchor_store_unwritable': {
    happened: 'For some time the API has not been able to write to the store that keeps the audit anchors.',
    broke: 'Payments go on and nobody is held. New anchors are in memory alone, so a restart would forget them.',
    next: 'Look at the store on Azure before the next restart or release: playbook section H.',
  },
  'audit.anchor_store_write_failed': {
    happened: 'Writing the latest audit anchors to their store failed or ran out of time.',
    broke: 'Nothing yet: they stay in memory and payments go on.',
    next: 'It is tried again at the next check. If this was at a stop, the next start reads the last ones written.',
  },
  'audit.daily_check_overdue': {
    happened: "Some organisations' daily check of their older audit history waited over an hour past its turn.",
    broke: 'An old audit record deleted or hidden there is found later than the 24 hours promised. Nobody is held.',
    next: 'See whether the database is slow or the tamper check runs out of time; add capacity if it stays.',
  },
  'audit.full_pass_behind': {
    happened: "The regular full read of the audit history ran out of time before reading this run's share.",
    broke: 'Nothing yet: what was left is read next time. If it goes on, old records are read later than promised.',
    next: 'If it repeats, add capacity: a faster database, or more time for the check.',
  },
  'audit.full_pass_overdue': {
    happened: "Some organisations' whole audit history has not been read through in 7 days, as promised.",
    broke: 'An old audit record edited there is found later than promised; backups can still undo it. Nobody is held.',
    next: 'See whether the database is slow or the tamper check runs out of time, and add capacity.',
  },
  'audit.rebased': {
    happened: "The operator moved an audit chain's trusted point on with a signed rebase.",
    broke: 'The tamper check now trusts that chain from the new point; what it trusted before is set aside.',
    next: 'Find the incident that asked for it. If none did, the rebase key was used by someone else: treat it as a break-in.',
  },
  'audit.backlog': {
    happened: 'A record had too much unchecked recent history to be verified while showing a list.',
    broke: 'That record was left off the list; the rest of the list was shown.',
    next: 'Nothing to do if it is rare. If it repeats for the same record, look into why its history is piling up.',
  },
  'audit.integrity_failed': {
    happened:
      'A tamper check found records, the audit trail or the database set-up changed, or could not check them for too long.',
    broke: 'What met it was refused or stopped; an organisation found tampered with is held.',
    next: 'Follow the incident runbook as for a break-in; if the clocks differ, check server time first.',
  },
  'audit.hold_not_kept': {
    happened: 'A security hold that could not be recorded could not be written to the waiting list either.',
    broke: 'Only the process that found it knows of it, and a restart would forget it.',
    next: 'Check the database first. The process keeps trying both, and the tamper alarm before this line still stands.',
  },
  'audit.holds_waiting_past_limit': {
    happened: 'The list of security holds waiting is longer than honest work would leave.',
    broke: 'At its read limit a process reads only part. Payments read the list themselves.',
    next: 'Treat it as tampering: find who can write to the database, delete the forged rows, then clear any hold once the row-gone alarms stop.',
  },
  'audit.holds_waiting_past_memory': {
    happened: 'A process left some of the list of security holds waiting out of its memory, at its limit.',
    broke: 'Nothing passes: they stay on the list, which payments read.',
    next: 'Treat it as tampering: find who can write to the database, delete the forged rows, then clear any hold once the row-gone alarms stop.',
  },
  'audit.holds_waiting_unread': {
    happened: 'A process could not read the list of security holds waiting to be recorded.',
    broke:
      'It learns of a hold left by another process a little later. Payments still read the list themselves, so none goes through on this.',
    next: 'Nothing if it passes; it tries again in 5 seconds. If it repeats, check the database.',
  },
  'audit.integrity_hold_set': {
    happened: 'An organisation was put on its security hold because something of its was found tampered with.',
    broke: 'Its payments are not passed to the payment partner until an admin of the organisation clears the hold.',
    next: 'Investigate the tamper alarm before it and record the findings; then an admin can clear the hold.',
  },
  'audit_log.kept_names_unreadable': {
    happened: 'Some saved names or email addresses of people in an audit or activity log could not be opened.',
    broke: 'Those people show without that saved detail on the page or download, unless the login service gave it.',
    next: 'If it repeats, check the database: a saved copy that will not open may have been altered or copied.',
  },
  'audit_log.names_unavailable': {
    happened:
      "The login service did not answer when an audit or activity log page or download asked for people's names.",
    broke: "People are named from Agent X's saved copy instead, or shown without a name where there is none.",
    next: 'Check the login service is up. The next page or download asks it again.',
  },
  'auth.login_service_sign_out_failed': {
    happened: 'A person signed out, but their session at the login service could not be ended.',
    broke: 'Their Agent X session ended anyway, but they may still be signed in at the login service.',
    next: 'Check the login service is up. If it keeps failing, see the runbook.',
  },
  'auth.sign_in_failed': {
    happened: 'A sign-in attempt was refused.',
    broke: 'That person was not signed in; the attempt was noted as a security event.',
    next: 'They can try again. Many in a row may mean someone is trying to get into an account.',
  },
  'auth.sign_in_unavailable': {
    happened: 'A sign-in could not go ahead because the login service could not be reached.',
    broke: 'The person was not signed in and was asked to try again shortly.',
    next: 'It usually clears once the login service wakes up. If it keeps happening, check the login service is up.',
  },
  'auth.sign_ins_capped': {
    happened: 'So many sign-ins were under way at once that Agent X let in only networks with few under way.',
    broke: 'People on a busy network were asked to try again shortly; everyone else signs in as usual.',
    next: 'Look for many addresses starting sign-ins over and over. They end within ten minutes.',
  },
  'auth.platform_chain_braked': {
    happened: 'The shared audit chain grew far past its last anchor, so new sign-ins and step-ups were refused.',
    broke: 'People wait a minute to sign in or confirm a change; sign-outs go on, and payments keep moving.',
    next: 'It lifts at the next anchor. If it lasts, check the anchor check runs.',
  },
  'auth.platform_growth_unread': {
    happened: "The sign-in brake could not read the shared audit chain's head, so it let this sign-in through.",
    broke: 'Nothing for now: the brake that keeps payments moving under a flood of sign-ins was off for 30 seconds.',
    next: 'Nothing if rare. If it repeats, the database is struggling: check its health.',
  },
  'auth.platform_growth_anchor_stale': {
    happened:
      "The shared audit chain grew past the sign-in brake's limit, but its last anchor is old, so the brake stayed off.",
    broke: 'Sign-ins and step-ups go on; some payments may wait until the anchor check runs again.',
    next: "The anchor check has stalled and alerts on its own: follow that alert's runbook to get it running.",
  },
  'auth.person_sessions_spent': {
    happened: 'One person signed in more than a hundred times in a day, so this sign-in was refused.',
    broke: 'Only that person waits; sessions they hold go on, and everyone else signs in as usual.',
    next: 'Find the person by the ID on this line and ask them; if it was not them, end their sessions and reset their sign-in.',
  },
  'auth.person_step_ups_spent': {
    happened:
      'One person confirmed more than two hundred changes by signing in again in a day, so this one was refused.',
    broke: "Only that person's change waits; they stay signed in, and everyone else carries on.",
    next: 'Find the person by the ID on this line and ask them; a busy approver may need more, else end their sessions.',
  },
  'auth.sign_ins_gave_way': {
    happened:
      'One address or network had more sign-ins under way than its share, so its oldest unfinished ones were let go.',
    broke: 'People there part-way through signing in must start again; new sign-ins still go ahead.',
    next: 'Nothing if rare: an office can share an address. If it goes on, block it at the front door.',
  },

  'auth.step_up_failed': {
    happened: "A person's check of who they are, before a sensitive change, failed.",
    broke: 'The change was refused; they stay signed in, and it was noted as a security event.',
    next: 'They can try again. Many in a row may mean someone is misusing an account.',
  },
  'consent_lapse.failed': {
    happened: 'A bank account whose consent has run out could not have that recorded.',
    broke: "The lapse is not yet in the organisation's record.",
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database and the integrity alarms.',
  },
  'consent_lapse.unreadable': {
    happened: "The list of an organisation's bank consents that have run out could not be read.",
    broke: 'No lapses were recorded for that organisation this run.',
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database.',
  },
  'db.connection_lost': {
    happened: 'A connection to the database dropped.',
    broke: 'Any request using it at that moment failed; the app replaces the connection by itself.',
    next: "Nothing to do if it is rare, such as during a database restart. If it repeats, check the database's health.",
  },
  'db.after_commit_failed': {
    happened: 'A step meant to run after a change was saved in the database failed.',
    broke: 'The change is saved. Only the tamper check of the newest records waits for their next read.',
    next: 'Nothing urgent. If it repeats, report it as a fault with the error shown.',
  },
  'db.migration.connection_lost': {
    happened: 'The database update job lost its connection to the database.',
    broke: 'The update in progress did not finish; any part not saved was undone.',
    next: 'Check the database is up, then run the update job again; it carries on from where it stopped.',
  },
  'db.migration.lock_wait_ran_out': {
    happened: 'A database update waited too long for a table that was in use.',
    broke: 'Nothing changed yet: that update was undone and is tried again after a short pause, up to 5 tries.',
    next: 'Nothing to do. If all 5 tries fail, the job stops: run it again at a quieter time.',
  },
  'db.migration.deadlocked': {
    happened:
      'A database update and the app each waited for a table the other held, so the database stopped the update.',
    broke: 'Nothing changed yet: that update was undone whole and is tried again after a short pause, up to 5 tries.',
    next: 'Nothing to do. If all 5 tries fail, the job stops: run it again at a quieter time.',
  },
  'db.migration.invalid_index_dropped': {
    happened: 'A database update found an index an earlier try of it had left half built.',
    broke: 'Nothing: that index only made some reads faster. It was removed and is being built again now.',
    next: 'Nothing to do, unless the update fails again: then read its own error.',
  },
  'db.migration.ledger_not_counted': {
    happened: 'The database update job applied its changes but could not count its list of applied changes.',
    broke: 'Nothing: the changes are in. An older copy starting during this release raises the integrity alarm.',
    next: 'Nothing, unless that alarm came: then check the release finished, and run the job again.',
  },
  'db.migration.rollback_failed': {
    happened: 'A database update failed, and undoing it failed too.',
    broke: 'The connection is likely lost; closing it undoes the update anyway, so nothing half-done is kept.',
    next: "Look at the update's own error, fix the cause and run the update job again.",
  },
  'db.pool_wait_ran_out': {
    happened: 'Every database connection this API holds was in use, and one piece of work waited too long for one.',
    broke: 'It was told busy, send again; nothing of it began, and sending again cannot do it twice.',
    next: 'Look at how busy the database is and what holds connections. If it keeps coming, it needs more room.',
  },
  'connection_token.refused': {
    happened: "An MCP connection's token was turned away: the server no longer holds the key version it was made with.",
    broke: 'That connected app cannot act as its agent; nothing it asked for was done.',
    next: "Put the retired key version back in the app's settings, or have the person connect the app again.",
  },
  'connection_token.check_in_trouble': {
    happened: "An MCP connection's token check hit a database limit or lost a deadlock.",
    broke: 'That one MCP request was told busy, send again. Other organisations carried on.',
    next: "Nothing to do if rare. If often, look at what is holding that organisation's rows.",
  },
  'oauth.refresh_reused': {
    happened: "An MCP connection's refresh token was used twice, so its connection was revoked at once.",
    broke: 'The app, and anyone who copied its token, can no longer act as the agent until it is connected again.',
    next: 'If the person did not expect it, their app may be leaking its tokens: tell them and their admins.',
  },
  'oauth.code_reused': {
    happened: 'A one-time OAuth sign-in code was sent a second time, so the connection it made was revoked at once.',
    broke: 'That connection no longer works; the person must connect the app again.',
    next: 'If it repeats for one app, its sign-in may be intercepted or broken: look at which app on these lines.',
  },
  'oauth.seal_key_not_held': {
    happened: "An MCP app's sign-in was turned away: the key version it was sealed with is no longer held.",
    broke: 'That app got no tokens; the person must connect it again.',
    next: 'It stops by itself 15 minutes after a key rotation. If not, restore the retired key version.',
  },
  'oauth.registrations_capped': {
    happened:
      "Today's MCP app registrations passed Agent X's total, so a network that had registered a few was refused.",
    broke: "Only busy networks wait; a network's first few apps still register, and registered apps still connect.",
    next: 'Look for many networks registering over and over: a spread-out attack.',
  },
  'oauth.registrations_past_ceiling': {
    happened: "Today's MCP app registrations passed five times Agent X's daily total, from many quiet networks.",
    broke: 'Nobody was refused: quiet networks still register. The table grows far faster than any real day.',
    next: 'Look for many networks each registering a few apps: a spread-out attack. Block them at the front door.',
  },
  'oauth.flows_past_ceiling': {
    happened: 'Open OAuth sign-ins passed five times their total, from many quiet networks.',
    broke: 'Nobody was refused: quiet networks still connect. The table grows far faster than any real use.',
    next: 'Look for many addresses each opening a few sign-ins: a spread-out attack. Block them at the front door.',
  },
  'oauth.ceiling_unread': {
    happened: 'The check that counts MCP app registrations or open OAuth sign-ins against their alarm could not read.',
    broke: 'Nothing was refused; only that alarm was not checked this minute.',
    next: 'Nothing if rare: it counts again within a minute. If it repeats, check the database is healthy.',
  },
  'oauth.flows_capped': {
    happened:
      'So many OAuth sign-ins were under way that Agent X refused new ones from networks already holding a few.',
    broke:
      'Only people on those networks were told to try again soon; others still connect, and connected apps carry on.',
    next: 'Look for many addresses opening sign-ins over and over. They end within minutes.',
  },
  'oauth.source_capped': {
    happened: 'One address or network asked for more OAuth sign-ins or registrations than its share.',
    broke: 'Only that address or network was told to wait; everyone else connects as usual.',
    next: 'Nothing if rare: an office can share an address. If it goes on, block it at the front door.',
  },
  'oauth.device_lookups_capped': {
    happened: 'Many device codes typed into the console failed in the last minute, across all networks.',
    broke: 'Nothing was stopped by it: each network is held to its own share, so no one else waits.',
    next: 'Someone may be guessing codes from many networks and accounts. If it repeats, find who sends them.',
  },
  'oauth.device_lookups_network_held': {
    happened: 'Too many device codes typed from one network failed in the last minute, so its lookups were paused.',
    broke: 'Only people on that network were told to wait up to a minute; everyone else connects as usual.',
    next: 'Nothing if rare: an office can share an address. If it goes on, block that network at the front door.',
  },
  'oauth.device_code_contested': {
    happened: 'A device’s code was typed by someone other than the person who already claimed it.',
    broke: 'Nothing was given away. After three such tries the device’s request is refused and must be started again.',
    next: 'Nothing if rare: a person may have used a second browser. If often, the codes may be seen or shared.',
  },
  'oauth.client_network_sweep_failed': {
    happened: 'The clean-up that forgets which network an MCP app registered from, a day on, failed.',
    broke: 'Those networks are kept a little longer; nothing a person or app does is affected.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'oauth.grant_in_trouble': {
    happened: 'An OAuth token or revocation request hit a database limit or lost a deadlock.',
    broke: 'That one request was told to try again shortly; nothing of it was kept.',
    next: "Nothing to do if rare. If often, look at what is holding that organisation's rows.",
  },
  'oauth.flow_sweep_failed': {
    happened: 'The clean-up of ended OAuth sign-in flows failed.',
    broke: 'Ended flows stay a little longer; nothing a person or app does is affected.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'oauth.client_metadata_refused': {
    happened: "An MCP app's metadata document, on an allowed site, couldn't be fetched or wasn't valid.",
    broke: 'That app cannot connect until it can be read; other apps are not affected.',
    next: 'The reason says why: a timeout or refusal is the site or network; a bad document is the app maker’s.',
  },
  'oauth.client_metadata_capped': {
    happened: "MCP apps' metadata documents were asked for from one site more than 20 times in a minute.",
    broke: 'Apps from that site not already known were refused for the rest of the minute; known ones carry on.',
    next: 'Someone may be varying addresses to make Agent X fetch: look for one source sending many authorize calls.',
  },
  'oauth.client_metadata_stale': {
    happened: "An MCP app's metadata document couldn't be fetched again, so the copy kept from before was used.",
    broke: 'Nothing yet: the app still connects. Past 7 days without a fresh copy, it would be refused.',
    next: 'The reason says why: if the site stays down or refuses for days, tell the app maker.',
  },
  'oauth.client_unsealed': {
    happened: "An MCP app's kept record had no seal, so it was not used.",
    broke: 'An app with its own document is fetched again; an app that registered itself must register again.',
    next: 'Old records or a key change explain it. Otherwise treat it as tampering.',
  },
  'oauth.client_metadata_sweep_failed': {
    happened: 'The clean-up of MCP apps’ metadata documents past their day failed.',
    broke: 'Those documents stay a little longer; an app in use is fetched again anyway, so nothing is affected.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'oauth.client_sweep_failed': {
    happened: 'The clean-up of MCP apps that registered and never connected failed.',
    broke: 'Those registrations stay a little longer; nothing a person or app does is affected.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'agents.connection_tokens_sweep_failed': {
    happened: 'The daily clean-up of old MCP connection token records failed for one organisation or for all.',
    broke: 'Those records stay a little longer. None of them works any more, so nothing is at risk.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'agents.connection_tokens_sweep_crashed': {
    happened: 'The daily clean-up of old MCP connection token records hit an unexpected error.',
    broke: 'Some old records stay a little past their keeping time. None of them works any more.',
    next: 'The next clean-up runs about an hour later. If it repeats, a developer should look at it.',
  },
  'agent_key.check_in_trouble': {
    happened: 'An agent key check hit a database limit or lost a deadlock.',
    broke: 'That one request was told busy, send again. Other organisations carried on.',
    next: "Nothing to do if rare. If often, look at what is holding that organisation's rows.",
  },
  'api.decision_in_trouble': {
    happened: "An agent's spend decision hit a database limit or lost a deadlock.",
    broke: 'The agent was told busy and can send it again under the same key, so it cannot happen twice.',
    next: "Nothing to do if rare. If often, look at what is holding that organisation's rows.",
  },
  'api.stop_in_trouble': {
    happened: "An admin's stop or change hit a database limit, a lock wait or a deadlock.",
    broke:
      'The admin was told busy. It may or may not have taken effect, as the failure may have come after it was saved.',
    next: 'Send the same request again, which shows what it did. If this repeats, find what is holding the rows.',
  },
  'brake.routine_change_busy': {
    happened: "An admin's routine change could not get its lock in time, so it was not made.",
    broke: 'Nothing is at risk: the old rules still apply. The admin was told busy.',
    next: 'Try the change again shortly. If it keeps failing, find what is holding that organisation up.',
  },
  'brake.not_applied': {
    happened: 'An admin pressed a stop or changed an authority, and it could not get its lock or lost a deadlock.',
    broke: 'Nothing was stopped, so agents can still act. The admin was told busy.',
    next: 'Press it again. If it keeps failing, find the stuck database work and end it.',
  },
  'db.organisation_busy': {
    happened: "An organisation's agents were using their full share of the database, and one request waited too long.",
    broke: 'That request was told busy, send again; that cannot do it twice. Other organisations carried on.',
    next: "Nothing to do if rare. If often, look at what that organisation's agents send or hold.",
  },
  'db.transaction_left_open': {
    happened: 'A piece of Agent X left a database transaction open for over a minute, so the database ended it.',
    broke: 'That one piece of work was undone and its locks were freed. Other work carries on.',
    next: 'Tell the developer: this is a bug in Agent X, not a fault in the database.',
  },
  'db.schema_check_full_server': {
    happened: "The database's routine security check could not run: every connection was in use.",
    broke: 'Nothing yet: it is tried again. If it lasts too long, it becomes the integrity alarm.',
    next: 'Nothing to do if it passes, as in a restart. If it repeats, look at what holds the connections.',
  },
  'db.schema_release_drift_seen': {
    happened: 'The routine security check found a database rule this copy of Agent X was not built with.',
    broke: 'Nothing yet: if any later check finds such a rule, it becomes the integrity alarm.',
    next: 'Nothing to do during a release. With no release running, treat it as possible tampering.',
  },
  'db.schema_start_waits_release': {
    happened: "An older copy of Agent X tried to start during a release and found the release's new database rules.",
    broke: "Nothing yet: that copy did not start; the release's new copy should be serving shortly.",
    next: 'Nothing to do now. If this repeats past 30 minutes, the integrity alarm is raised.',
  },
  'db.schema_unreadable': {
    happened: 'The database would not let Agent X read its own security set-up for the routine check.',
    broke:
      'The check could not vouch for the database: at start-up the app refuses to start; while running it carries on.',
    next: 'Check the database is up and its permissions are unchanged; if not, treat it as possible tampering.',
  },
  'db.tenant.leftover_discarded': {
    happened: 'A database connection still carried a setting left by an earlier request, so it was thrown away.',
    broke: 'Nothing leaked: another connection was used instead. It points to a bug or an attack.',
    next: 'Tell the developer so it can be investigated; it should never happen.',
  },
  'db.transaction_retried': {
    happened: 'Two database changes collided, so one was undone and is being tried again.',
    broke: 'Nothing is lost: it gets up to 3 tries in all, and fails only if the last one collides too.',
    next: 'Nothing to do if it is rare. A steady rise means busy records clash often: tell the developer.',
  },
  'db_setup.connection_lost': {
    happened: 'The database set-up job lost its connection to the database server.',
    broke: 'The set-up did not finish.',
    next: 'Check the database server is up, then run the set-up job again; it only creates what is missing.',
  },
  'db_setup.failed': {
    happened: 'The database set-up job failed.',
    broke:
      'The database server may not have all the logins and databases the platform needs, so the platform may not work on it.',
    next: 'Fix the problems the log lists, repairing the server by hand if it is half set up, then run the job again. It is safe to repeat.',
  },
  'db_setup.owner_rights_kept': {
    happened: 'The database set-up job could not give back extra rights it borrowed for one step.',
    broke: 'The set-up admin login still holds those rights for now; the step itself had already failed.',
    next: 'Run the set-up job again: its check reports the leftover rights and its run takes them back.',
  },
  'db_setup.rollback_failed': {
    happened: 'A database set-up step failed, and undoing it failed too.',
    broke: 'The connection is likely lost; closing it undoes the step anyway, so nothing half-done is kept.',
    next: "Look at the step's own error, fix the cause and run the set-up job again.",
  },
  'db_setup.start_refused': {
    happened: 'The database set-up job refused to start.',
    broke: "Nothing was done to the database server: the job's settings are wrong or missing.",
    next: 'Fix the settings the log lists, then run the job again.',
  },
  'factor_reset.confirmation_unreadable': {
    happened:
      "A contact's link to confirm a sign-in factor reset could not be checked: its saved secret would not open.",
    broke: 'The confirmation was refused and the reset was not moved on. The saved secret may have been altered.',
    next: 'Treat it as possible tampering with the database and follow the incident runbook.',
  },
  'factor_resets.removal_failed': {
    happened: "A due reset of a person's lost sign-in factor could not be carried out.",
    broke: 'Nothing was recorded for it and the reset stays due.',
    next: 'It is tried again at the next run, every 5 minutes. If it keeps failing, check the login service.',
  },
  'factor_resets.removed_after_cancel': {
    happened: "A person's sign-in factors were removed just as their reset was cancelled.",
    broke:
      "The reset shows as cancelled, but the factors are gone, and the person's admin or approver powers wait 7 days.",
    next: 'Ask the person to set up their sign-in factors again.',
  },
  'factor_resets.run_failed': {
    happened: 'The run that carries out due sign-in factor resets could not list the organisations.',
    broke: 'No resets were carried out this time; they stay due.',
    next: 'It is tried again at the next run, every 5 minutes. If it repeats, check the database.',
  },
  'factor_resets.unreadable': {
    happened: "An organisation's sign-in factor resets could not be read or trusted.",
    broke: 'None of its due resets were carried out this run; resets that cannot be trusted also put it on hold.',
    next: 'It is tried again at the next run, every 5 minutes. If it repeats, check the database and any tamper alarm.',
  },
  'funding_sources.consent_payees_differ': {
    happened: 'The bank link named other suppliers for a bank approval than when Agent X first kept it.',
    broke: 'Agent X still checks payments against the first list, so some may wait; no money is at risk.',
    next: 'Ask the payment partner if that approval changed; if so, approve a new list of suppliers.',
  },
  'funding_sources.currency_mismatch': {
    happened: "The bank link gave an account's limits in a different currency from the account.",
    broke:
      'Nothing of it was kept: a new link or list of suppliers was rejected, or an account already linked was paused.',
    next: 'Ask the bank to correct it, then link again, or an admin reactivates the paused account.',
  },
  'funding_sources.partner_answer_mismatch': {
    happened: 'The bank link answered about a different account or organisation than the one asked about.',
    broke:
      'Not believed: a new link or list of suppliers was rejected, or a refresh said the bank link is unavailable.',
    next: 'Raise it with the payment partner, then link again; if it repeats, see the runbook.',
  },
  'funding_sources.partner_page_refused': {
    happened: 'The bank link gave a web page that is not its own secure page, or one Agent X cannot keep.',
    broke: 'No account link or new list of suppliers was started, and the admin was told the bank link is unavailable.',
    next: 'Check the payment partner settings, and raise it with the partner if it repeats.',
  },
  'funding_sources.renewal_answer_older': {
    happened: "The bank link's answer for an approved list of suppliers was older than Agent X's own.",
    broke: 'Nothing changed: the list stays waiting, and payments to its new suppliers still wait.',
    next: 'Nothing if rare: checking it again takes the newer answer. If it repeats, raise it with the partner.',
  },
  'funding_sources.renewal_payees_mismatch': {
    happened: 'The bank link said a list of suppliers was approved, but named other suppliers than were sent.',
    broke: 'Not believed: the account keeps its approval, the list is closed as unknown, and the admins were told.',
    next: 'Raise it with the payment partner, then send the list again if it is still needed.',
  },
  'funding_sources.renewal_refused_by_partner': {
    happened: 'The payment partner refused to start the bank approval of a new list of suppliers.',
    broke: "Nothing went to the bank: the account's current approval stands, and the admin was told.",
    next: 'Read the reason on this line; if the partner says it does not know a supplier, raise it with them.',
  },
  'grant_summaries.build_failed': {
    happened: "One organisation's signed record of who gave each member their role could not be built.",
    broke:
      'Its supplier checks and payment confirmations read the full member history, and stop with an error if it is too long.',
    next: 'It is tried again in about an hour. If it keeps failing, check the error.',
  },
  'grant_summaries.run_failed': {
    happened: 'The list of organisations could not be read, so no signed role records were built this run.',
    broke: 'Nothing new was built; approvals still work from the full member history.',
    next: 'It is tried again in about an hour. If it keeps failing, check the database.',
  },
  'state_names.unnamed_since_walk': {
    happened: 'A record was written without links during the check, likely by the old version in a deploy.',
    broke: "This organisation's older records were not linked this run; nothing was held.",
    next: 'It is tried again in about an hour. If it repeats, look for an old version still running.',
  },
  'state_names.unnamed_too_long': {
    happened: "The oldest of one organisation's records still waiting to be linked is over a day old.",
    broke: 'A missing older event about its records is not caught as tampering.',
    next: 'Read its warnings: an old version still running, database edits, or records changing every run.',
  },
  'state_names.failed': {
    happened: "One organisation's older records could not all be given the links that protect their history.",
    broke: 'Those not reached are still read from the log alone; nothing else changed.',
    next: 'It is tried again in about an hour. If it keeps failing, check the error.',
  },
  'state_names.witness_stale': {
    happened: 'Older records were not linked this run: the witness store could not be read whole just before.',
    broke: 'Nothing: linking waits, so no record is linked without every recent chain head checked.',
    next: 'It is tried again in about an hour. If it repeats, see the witness read failure lines.',
  },
  'state_names.run_failed': {
    happened: 'The list of organisations could not be read, so no older records were linked this run.',
    broke: 'Nothing changed; older records are still read from the log alone.',
    next: 'It is tried again in about an hour. If it keeps failing, check the database.',
  },
  'health.check_failed': {
    happened: "One of the API's health checks failed.",
    broke: 'The API told the uptime monitors it is unavailable.',
    next: 'Check which part the log names and whether it recovers by itself.',
  },
  'machine_ids.failed': {
    happened: 'The API could not give a starting login service (Zitadel) copy its machine number.',
    broke: 'That copy restarts and serves no sign-ins until it gets one; running copies are fine.',
    next: 'Check the database is answering; the line carries its error. See the runbook.',
  },
  'machine_ids.refused': {
    happened: 'Something in our Azure network asked for a login service machine number without the shared header.',
    broke: 'Nothing was handed out. A Zitadel copy that asked restarts until its header matches.',
    next: 'Check Zitadel and the API mount the same zitadel-machine-config secret; else find who asked.',
  },
  'hold_history.failed': {
    happened: 'The full history check for an organisation on an integrity hold failed.',
    broke: 'The hold cannot be cleared until this check finishes.',
    next: 'It starts again from the beginning at the next run, about 30 seconds later. If it keeps failing, check the database.',
  },
  'hold_history.run_failed': {
    happened: 'The list of organisations could not be read, so the history check for held organisations was skipped.',
    broke: "No held organisation's history was checked this run.",
    next: 'It is tried again at the next run, about 30 seconds later. If it keeps failing, check the database.',
  },
  'hold_history.tampered': {
    happened: 'The full history check for an organisation on an integrity hold found records that were tampered with.',
    broke: 'The hold stays in place, and the integrity alarm was raised.',
    next: 'Find out what changed the records and put them right; the check then starts again.',
  },
  'handoff.answer_unrecorded': {
    happened: "A payment was handed to the bank, but the bank's answer could not be written down.",
    broke: 'The payment is kept as waiting for an answer, and nothing is sent again.',
    next: 'It is marked unknown and checked against the bank. If this repeats, a developer should read the error.',
  },
  'handoff.marked_unknown': {
    happened: 'A payment sent to the bank had no recorded answer after 10 minutes, so it was marked unknown.',
    broke: 'Its money stays held and it is never sent again; the bank may or may not have paid it.',
    next: "Check it against the bank's record. If this happens often, a developer should look at the hand-off.",
  },
  'handoff.failed': {
    happened: 'Checking an approved payment before handing it to the bank failed.',
    broke: 'That payment was not sent and waits, its money still held.',
    next: 'It is tried again in about 10 seconds. If it keeps failing, a developer should read the error.',
  },
  'handoff.held_before_sending': {
    happened: 'A last check of the audit records before paying the bank raised a doubt.',
    broke: 'That payment was not sent; its money stays held and the bank check settles it.',
    next: 'Read the reason: a cut means the database was changed, so follow the incident runbook.',
  },
  'handoff.read_moved': {
    happened: 'An approved payment’s records changed between its checks and the audit trail’s last check.',
    broke: 'Nothing was sent. The payment waits and is checked again on the next run, in about 10 seconds.',
    next: 'Nothing if rare. If it repeats, someone may be changing the database: follow the incident runbook.',
  },
  'handoff.read_moved_repeatedly': {
    happened: 'An organisation’s payment checks kept finding its records changed between reads, many times in a row.',
    broke: 'Its approved payments wait, unsent, while it goes on.',
    next: 'Treat it as someone changing the database: follow the incident runbook and look at that organisation.',
  },
  'handoff.queue_stale': {
    happened: 'Approved payments have waited over 15 minutes without being handed to the bank, for no known reason.',
    broke: 'Those payments are not sent; their money stays held.',
    next: 'Check the hand-off errors in the log and the database. It is said again in 15 minutes if they still wait.',
  },
  'handoff.queue_unread': {
    happened: "The hand-off couldn't count the approved payments left waiting.",
    broke: 'A payment stuck before the bank may go unnoticed until it can.',
    next: 'It is tried again in about 10 seconds. If it keeps failing, check the database.',
  },
  'handoff.partner_timeout': {
    happened: "The bank didn't answer a payment handed to it within 30 seconds.",
    broke: 'Whether the bank took it is not known, so it is marked unknown and never sent again.',
    next: "It is checked against the bank's record. If this keeps happening, the bank's service may be slow or down.",
  },
  'partner.live_refused': {
    happened: "The live bank adapter refused to send a payment because this copy of the API didn't start in live mode.",
    broke: 'Nothing was sent to the bank. The payment is marked unknown and never sent again.',
    next: 'Treat it as a wiring fault: stop and check this release before any more payments. See the live-money gate.',
  },
  'handoff.partner_failed': {
    happened: 'Handing a payment to the bank failed in an unexpected way.',
    broke: 'Whether the bank took it is not known, so it is marked unknown and never sent again.',
    next: 'It is checked against the bank. A developer should read the error.',
  },
  'handoff.sweep_failed': {
    happened: "Checking for payments left waiting for the bank's answer failed.",
    broke: 'A payment with no answer may not be marked unknown yet; its money stays held and nothing is sent again.',
    next: 'It is tried again in about a minute. If it keeps failing, a developer should read the error.',
  },
  'handoff.run_failed': {
    happened: 'The list of organisations could not be read, so no approved payments were handed to the bank.',
    broke: 'Approved payments wait, their money still held.',
    next: 'It is tried again in about 10 seconds. If it keeps failing, check the database.',
  },
  'handoff.pause_unread': {
    happened: "The hand-off pause couldn't be read, so no approved payments went to the bank this run.",
    broke: 'Approved payments wait, their money still held.',
    next: 'It is tried again in about 10 seconds. If it keeps failing, check the database.',
  },
  'handoff.bank_held': {
    happened: 'The bank gave no clear answer to payments from several organisations, so new ones are held back.',
    broke: 'Approved payments wait, their money still held. Nothing already sent is sent again.',
    next: 'When a status check answers, a few go to test the way, more as they are accepted. If it lasts, ask the bank.',
  },
  'handoff.hold_lasting': {
    happened: 'New payments have been held back for over 15 minutes because the bank is not answering them clearly.',
    broke: 'Approved payments wait, their money still held; a few at a time go to test the way.',
    next: 'Ask the bank what is wrong. It reopens by itself, in steps, as the bank accepts. Said again each 15 minutes.',
  },
  'handoff.bank_refusing': {
    happened: 'The bank has refused many payments from several organisations, and has accepted none since.',
    broke: 'Those payments failed, their money given back. Nothing else is stopped.',
    next: 'Check our access to the bank and its limits: this may be ours, not theirs. Then ask the bank.',
  },
  'handoff.lane_held': {
    happened:
      "The bank gave no clear answer to three of one organisation's payments in a row, so its are held for a time.",
    broke: 'Its approved payments wait, their money still held. Other organisations carry on.',
    next: 'One goes to test the way after the hold, once a status check answers. If it repeats, ask the bank why.',
  },
  'handoff.held_unrecorded': {
    happened: "An organisation's payments were held for the bank, but that could not be written in its audit log.",
    broke: 'The payments are still held and safe; the audit log is missing that one note for now.',
    next: 'It is tried again in about 10 seconds. If it keeps failing, a developer should read the error.',
  },
  'partner_event.refused': {
    happened:
      "A message sent as the payment partner's was refused: a bad signature, an old time or an unreadable body.",
    broke: 'Nothing was changed. The message was kept, encrypted, as security evidence.',
    next: 'If these keep coming, someone may be posing as the partner, or its key changed: check with the partner.',
  },
  'partner_event.unknown_reference': {
    happened: "The payment partner sent a message about a payment or consent Agent X doesn't hold.",
    broke: 'Nothing was changed. The message was kept, encrypted, for checking.',
    next: 'Check with the partner which payment it means: it may be one Agent X never handed off.',
  },
  'payment_check.lap_behind': {
    happened: 'Asking the bank again about older payments has taken longer than its allowed time.',
    broke: 'Some were not asked again in time. Nothing is lost: they stay as they were, their money held if it was.',
    next: 'It carries on where it was. If this repeats, the checks cannot keep up: a developer should look at the volume.',
  },
  'payment_check.nudge_given_up': {
    happened: "The payments a partner's message named couldn't be checked after 5 tries, so the message was set aside.",
    broke: 'Nothing is lost: those payments are still checked by the regular run, on its usual timing.',
    next: 'If this happens often, a developer should read the earlier errors for those payments.',
  },
  'payment_check.nudge_failed': {
    happened: "Checking the payments a partner's message named failed.",
    broke: 'Those payments are still checked by the regular run, on its usual timing.',
    next: 'It is tried again in about a minute. If it keeps failing, a developer should read the error.',
  },
  'payment_check.unreadable': {
    happened: "The bank's answer about a payment could not be read, or was about another payment.",
    broke: 'A payment under way is marked unknown, its money held; it is never counted as paid.',
    next: "Check the payment against the bank's record. If this repeats, a developer should read the error.",
  },
  'handoff.unreadable': {
    happened: "The bank's answer to a payment just sent was about another payment, or another amount.",
    broke: 'A payment still waiting is marked unknown, its money held; one already moved is left; never paid on it.',
    next: "Check the payment against the bank's record; a developer should read the error, as answers may be mixed up.",
  },
  'handoff.refused_late': {
    happened: 'The bank refused a payment after its own status check had already found it under way.',
    broke: "Nothing: the bank's status stands and the payment is not marked failed on the late refusal.",
    next: 'Ask the bank which answer is right. The regular bank check keeps following the payment.',
  },
  'handoff.rejected_unproven': {
    happened: 'The bank answered a new payment as rejected, but not that the money stayed in the account.',
    broke: 'The payment is marked unknown and its money stays held until the bank proves what happened.',
    next: 'Ask the bank whether the money left the account, then settle the payment.',
  },
  'payment_check.rejected_unproven': {
    happened: 'The bank said a payment was rejected, but not that the money stayed in the account.',
    broke: 'The payment is marked unknown and its money stays held until the bank proves what happened.',
    next: 'Ask the bank whether the money left the account, then settle the payment.',
  },
  'payment_check.contradicts': {
    happened: 'The bank now says something different about a payment that was already settled.',
    broke: "The payment is left as it was settled; the bank's new answer is kept beside it.",
    next: "Check the payment against the bank's record and settle the difference with the bank.",
  },
  'payment_check.not_found_long': {
    happened: 'The bank still cannot find a payment handed to it more than 10 minutes ago.',
    broke: 'The payment stays waiting, its money held; nothing is sent again.',
    next: "The regular checks go on. The organisation's admins are emailed once to follow it up with their bank.",
  },
  'payment_check.unmatched': {
    happened: "A payment's answer was lost, and more than one bank payment looks like it.",
    broke: 'It is marked unknown, its money held; Agent X does not guess, and nothing is sent again.',
    next: 'Its admins are emailed once to confirm with their bank which one it is.',
  },
  'payment_check.ref_mismatch': {
    happened:
      "Two admins marked a payment paid naming one of the bank's payments, and the bank says that one isn't it.",
    broke: 'The payment stays marked paid, and its supplier is not emailed; nothing is sent again.',
    next: 'Its admins are emailed once to check with their bank which payment it was.',
  },
  'payment_check.paid_unconfirmed': {
    happened: "Two admins marked a payment paid nearly a week ago, and the bank's own records still haven't agreed.",
    broke: 'The payment stays marked paid; its supplier has not been emailed, and Agent X stops checking it soon.',
    next: 'Its admins are emailed once to confirm the payment with their bank, and to tell the supplier themselves.',
  },
  'payment_check.still_unknown': {
    happened: 'A payment has been unknown for more than a day.',
    broke: 'Its money stays held, and the agent cannot ask for the same order again.',
    next: 'Ask the bank what happened to it, then settle it.',
  },
  'payment_check.bank_unavailable': {
    happened: 'The bank could not be reached to check payments under way; after 3 in a row the run stopped.',
    broke: 'Those payments stay as they were, their money held; nothing is sent again.',
    next: 'They are checked again in about a minute. If this keeps happening, the bank may be down.',
  },
  'payment_check.list_failed': {
    happened: "An organisation's payments under way could not be listed, so none of them were checked with the bank.",
    broke: 'Those payments stay as they were, their money held.',
    next: 'It is tried again in about a minute. If it keeps failing, a developer should read the error.',
  },
  'payment_check.failed': {
    happened: "Recording the bank's answer about a payment failed.",
    broke: 'The payment stays as it was, its money held.',
    next: 'It is checked again at the next run. If it keeps failing, a developer should read the error.',
  },
  'payment_check.run_failed': {
    happened: 'The list of organisations could not be read, so no payments were checked with the bank.',
    broke: 'Payments under way stay as they were, their money held.',
    next: 'It is tried again in about a minute. If it keeps failing, check the database.',
  },
  'holdings_check.failed': {
    happened: "The regular check of an organisation's spend requests against their budget holds failed.",
    broke: "Part of that organisation's requests went unchecked this run.",
    next: 'It carries on from where it stopped at the next run, about 15 minutes later. If it keeps failing, check the database.',
  },
  'holdings_check.run_failed': {
    happened: 'The list of organisations could not be read, so the budget-hold check was skipped.',
    broke: "No organisation's spend requests were checked this run.",
    next: 'It is tried again at the next run, about 15 minutes later. If it keeps failing, check the database.',
  },
  'month_totals.cutover_failed': {
    happened: "Moving an organisation's monthly spending limits onto signed running totals failed.",
    broke: "That organisation's agents can't spend under a mandate yet: their requests are answered busy.",
    next: 'It is tried again at the next run, about 15 minutes later. If it keeps failing, check the database and the error.',
  },
  'month_totals.cutover_held': {
    happened: "An organisation's monthly limits were not moved onto signed totals: a record can't be trusted.",
    broke: 'The organisation is on hold and its agents are answered busy.',
    next: 'Follow the integrity alarm raised with it. Once the hold is cleared the move is tried again.',
  },
  'payee_windows.cutover_failed': {
    happened: "Moving an organisation's split-payment check onto signed hourly totals failed.",
    broke: "That organisation's agents can't spend under a mandate yet: their requests are answered busy.",
    next: 'It is tried again at the next run, about 15 minutes later. If it keeps failing, check the database and the error.',
  },
  'payee_windows.cutover_held': {
    happened: "An organisation's split-payment check was not moved onto signed totals: a record can't be trusted.",
    broke: 'The organisation is on hold and its agents are answered busy.',
    next: 'Follow the integrity alarm raised with it. Once the hold is cleared the move is tried again.',
  },
  'order_slots.cutover_failed': {
    happened: "Moving an organisation's duplicate-order check onto signed order slots failed.",
    broke: "That organisation's agents can't spend under a mandate yet: their requests are answered busy.",
    next: 'It is tried again at the next run, about 15 minutes later. If it keeps failing, check the database and the error.',
  },
  'order_slots.cutover_held': {
    happened:
      "An organisation's duplicate-order check was not moved onto signed order slots: a record can't be trusted.",
    broke: 'The organisation is on hold and its agents are answered busy.',
    next: 'Follow the integrity alarm raised with it. Once the hold is cleared the move is tried again.',
  },
  'http.framework_log': {
    happened: 'The web server reported a problem of its own while handling a request.',
    broke: 'That request may not have been answered properly.',
    next: 'Nothing to do if it is rare. If it repeats, a developer should look at the detail in the log.',
  },
  'http.request_completed': {
    happened: 'A request was handled, but its answer failed on its way back to the caller.',
    broke: 'The caller may not have received the answer, though the work was done.',
    next: 'Nothing to do if it is rare: a change sent again with its repeat key is not done twice. If it repeats, check the network.',
  },
  'http.request_failed': {
    happened: 'An unexpected error stopped a request from being handled.',
    broke: 'The caller got a general error, and that request was not completed.',
    next: 'The caller can try again. If it repeats, a developer should look at the cause.',
  },
  'http.request_rate_limited': {
    happened: 'A caller sending too many requests was refused, and that refusal failed on its way back.',
    broke: 'The caller may not have been told to slow down; nothing else was affected.',
    next: 'Nothing to do if it is rare. If it repeats, check the network.',
  },
  'idempotency.busy': {
    happened: 'A request waited too long for an earlier copy of itself that was still being handled.',
    broke: 'This copy was turned away as busy and nothing was saved from it; the earlier one carries on.',
    next: 'Nothing to do: the sender can send it again. If it happens often, the database may be slow.',
  },
  'idempotency.conflict': {
    happened: 'A request reused a retry key that was already used for a different request.',
    broke: 'It was refused and nothing was saved from it; the first request stands as it was.',
    next: 'Nothing to do on our side: the sender should use a new key for a new request.',
  },
  'idempotency.key_not_held': {
    happened:
      'A repeated request could not be checked: the security key version its first copy was saved with is no longer held.',
    broke: 'The request was refused and nothing was saved from it.',
    next: "Put the retired key version back in the app's settings until its saved requests are 30 days old.",
  },
  'idempotency.not_applied': {
    happened: "A request's saved result had already been filled in by something other than the app.",
    broke: 'The request was refused and all it did was undone. Something outside the app may be changing the database.',
    next: 'Treat it as possible tampering and follow the incident runbook.',
  },
  'idempotency.rollback_failed': {
    happened: 'A request failed, and undoing its partial work failed too.',
    broke: 'The request did not go through and none of it was kept; the database connection may have dropped.',
    next: "Nothing to do if it is rare. If it repeats, check the database's health.",
  },
  'idempotency.sweep_crashed': {
    happened: 'The hourly clean-up of old repeat-request guards hit an unexpected error.',
    broke: 'Guards past their 30 days may not have been deleted; they only take up a little room.',
    next: 'The next clean-up runs about an hour later. If it repeats, a developer should look at it.',
  },
  'db.round_trip_failed': {
    happened: 'The timed check of how long a trip to the database takes failed or did not finish in time.',
    broke: 'Nothing else: no request depends on it. If the database itself is failing, other alerts say so.',
    next: 'It runs again within 15 seconds. If it keeps failing, check that the API can reach the database.',
  },
  'idempotency.sweep_failed': {
    happened: 'The hourly clean-up of old repeat-request guards failed for one organisation or for all.',
    broke: 'Guards past their 30 days were not deleted this time; they only take up a little room.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'idempotency.unreadable': {
    happened: "A request's saved retry record could not be read, or held no result.",
    broke: 'The request was refused and nothing was saved. Something outside the app may have changed the database.',
    next: 'Treat it as possible tampering: check the database and follow the incident runbook.',
  },
  'identity.contact_fill_failed': {
    happened: "The hourly job that saves people's names from the login service stopped part-way.",
    broke: 'Some people still have no saved name, so audit logs may show them without one.',
    next: 'It is tried again at the next hourly run. If it keeps failing, check the login service.',
  },
  'identity.flow_sweep_failed': {
    happened: 'The hourly clean-up of unfinished sign-ins failed.',
    broke: 'Some old unfinished sign-ins were not deleted this time.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'identity.records_filling': {
    happened:
      "An organisation's contacts or sign-in resets passed half of what a list reads, or a hold clearing found over eight thousand of one kind of record.",
    broke: 'Nothing yet. A list past its limit stops working; a hold clearing only gets slower.',
    next: 'Find out why the organisation has so many, and tell the developer.',
  },
  'identity.session_sweep_failed': {
    happened: 'The hourly clean-up of ended sign-in sessions failed.',
    broke: 'Some old sign-in sessions were not deleted this time; none can be used again.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'identity.sessions_all_ended': {
    happened: 'The sign-in records were found cut back by someone with direct access to the database.',
    broke: 'Everyone on the console was signed out once and can sign in again with their passkey.',
    next: 'An operator should find who changed the records. If it comes again at each restart, record a rebase.',
  },
  'identity.sessions_all_end_failed': {
    happened: 'The sign-in records were found cut back, but signing everyone out once could not be saved.',
    broke: 'Nobody can use the console on this copy of the server for now.',
    next: 'It is tried again within a minute. Check the database, then follow the incident runbook.',
  },
  'identity.passkey_login_service_failed': {
    happened: 'While someone added a passkey in Agent X, the login service failed or refused our call.',
    broke: 'That passkey was not added, and the page asked them to start again; nothing else changed.',
    next: 'Nothing if rare. If it repeats, check the login service is up; this line says which step failed.',
  },
  'identity.passkey_token_kept': {
    happened: "The login service did not take back a person's access token we held for adding a passkey.",
    broke: 'We deleted our copy, but the token stays valid at the login service until it runs out on its own.',
    next: 'Nothing if rare. If it repeats, check the login service answers token revocation and sign-in is on.',
  },
  'identity.passkey_addition_sweep_failed': {
    happened: 'The clean-up of passkey additions left unfinished failed.',
    broke:
      'Unfinished additions wait a little longer before they are deleted; nobody can use them, as each is past its time.',
    next: 'Nothing if the next run succeeds. If it keeps failing, read the error on this line; the database may be busy.',
  },
  'identity.sign_out_unwitnessed': {
    happened: 'Someone signed out, but the record of it did not reach the witness store in time.',
    broke: 'Nothing: they are signed out. The record is still queued and goes out as soon as the store answers.',
    next: 'Nothing if it is rare. If it repeats, check the witness store: a write failure line will say more.',
  },
  'identity.step_up_challenge_sweep_failed': {
    happened: 'The hourly clean-up of expired identity re-checks failed.',
    broke: 'Some old identity re-checks were not deleted this time; none can be used again.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'idp.impersonated': {
    happened: 'The login service recorded someone acting as another person, which Agent X never turns on.',
    broke: "It was copied to the audit trail. Someone may have misused the login service's admin powers.",
    next: "Treat it as a possible break-in: check the login service's admin accounts and follow the incident runbook.",
  },
  'idp.rights_changed': {
    happened: 'Someone was given, changed or removed admin rights inside the login service itself.',
    broke: "It was copied to the audit trail. Those rights can change anyone's sign-in.",
    next: 'Check the change was planned; if not, treat it as a possible break-in and follow the runbook.',
  },
  'idp.token_issued': {
    happened: 'The login service issued an access token for a login.',
    broke: 'It was copied to the audit trail. Such a token lets a program sign in without a person.',
    next: 'Check it was planned; if not, remove the token in the login service and follow the runbook.',
  },
  'idp_events.keys_unread': {
    happened: 'After a person added a security key, the login service could not say which keys they hold.',
    broke:
      'To stay safe, the new key counts as a risky change: that person goes 7 days without admin or approver powers.',
    next: 'Nothing to do if the person added the key themselves; the 7 days pass by themselves.',
  },
  'idp_events.run_failed': {
    happened: "The job that copies the login service's admin events into the audit trail failed this run.",
    broke: 'Events not yet copied are waiting; any copied before the failure are kept.',
    next: 'It carries on from where it stopped at the next run, every 5 minutes. If it repeats, check the login service.',
  },
  'idp_events.changes_late': {
    happened: 'The job copying sign-in changes from the login service is over two runs behind.',
    broke: 'Changed passwords or second factors are copied late, so their alarms are late too.',
    next: "Look for a flood of changes in the login service's history, and for failures on the job's lines.",
  },
  'idp_events.position_ahead': {
    happened: 'The login event copy job is already past a minute ago, so it read nothing this run.',
    broke: 'Login changes are copied late until the clock passes that point, a few minutes at most.',
    next: "Check the servers' clocks. If they agree, a row may be planted in the audit chain: see the runbook.",
  },
  'idp_events.tied_page_resets': {
    happened: 'A full page of password reset requests had the same time, so the copy job moved past that moment.',
    broke: 'Some reset requests from that moment may be missing from the audit trail; no sign-in change is.',
    next: "Nothing if rare. If it repeats, look for a reset request flood in the login service's history.",
  },
  'idp_events.tied_page': {
    happened: 'A full page of login service events all had the same time, so the copy job moved past that moment.',
    broke: 'Any more events from that exact moment may not have been copied into the audit trail.',
    next: "Check the login service's own event history for that moment for anything missed.",
  },
  'integrity_hold.chain_still_broken': {
    happened: "An admin tried to clear the organisation's security hold, but its audit trail is still broken.",
    broke: 'The clearing was refused, so the hold stays on.',
    next: "A broken audit trail needs an operator's restore, not an admin's button: follow the incident runbook.",
  },
  'integrity_hold.named_record_never_signed': {
    happened: "A security hold was cleared that names a record this organisation's chain never signed.",
    broke: 'Nothing: the record has no row and no history, so there was nothing to repair.',
    next: 'Read the tamper alarm from when the hold was set: it may have come from a forged row.',
  },
  'log.invalid_event': {
    happened: 'Part of the app wrote a log line with a badly formed name.',
    broke: 'The line was still kept, under a general name, so alerts that watch for its real name may miss it.',
    next: 'Tell the developer: it is a code mistake to fix.',
  },
  'log.suppressed': {
    happened: 'One kind of log line came too often in a minute, so further copies were held back and counted.',
    broke:
      'The count is exact, but their details are not in the log; held-back payment decisions stay in the audit trail.',
    next: 'Look at the kind of line it names: a flood usually means something is failing over and over.',
  },
  'mandate_expiry.failed': {
    happened: 'A mandate past its end date could not be marked as expired.',
    broke: 'It still shows as open, but no payment can be made under it.',
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database and the integrity alarms.',
  },
  'mandate_expiry.run_failed': {
    happened: 'The list of organisations could not be read, so the check for ended mandates was skipped.',
    broke: 'No mandate was marked as expired this run, but none can be spent past its end.',
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database.',
  },
  'mandate_expiry.unreadable': {
    happened: "An organisation's mandates past their end date could not be looked up.",
    broke: "None of that organisation's mandates was marked as expired this run, but none can be spent past its end.",
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database.',
  },
  'migrate.failed': {
    happened: 'The database update job failed during a release.',
    broke:
      'The new version was not put live. Earlier updates in the run stay in place; the failing one was normally undone.',
    next: 'If the database was busy, run the release again. Otherwise a developer must fix the update; one flagged part-done needs repair by hand.',
  },
  'migrate.start_refused': {
    happened: 'The database update job refused to start.',
    broke: 'No database update was made, so the release did not put the new version live.',
    next: 'Fix the settings the log lists, then run the release again.',
  },
  'notification.check_failed': {
    happened: "The notice check could not compare one organisation's queued emails with what was sent.",
    broke: 'A warning email deleted or held back there is not found until a later visit succeeds.',
    next: "It is tried again next run. If it repeats, check the database and the organisation's audit chain.",
  },
  'notification.check_run_failed': {
    happened: 'The notice check could not start its run: the list of organisations could not be read.',
    broke: 'No organisation was checked this run for deleted or held-back warning emails.',
    next: 'The next run tries again in five minutes. If it repeats, check the database.',
  },
  'notification.failed': {
    happened: 'An email notice could not be sent this time.',
    broke: 'Its recipient has not been told yet; a notice that can never be sent is given up at once.',
    next: 'It is tried again later, up to 8 tries in all. If many fail, check the email service and the login service.',
  },
  'notification.recipient_not_member': {
    happened: 'An email was due to someone who had left the organisation, or lost the role it was for.',
    broke: 'That email was not sent, so they were not told what the organisation now holds.',
    next: 'Nothing to do after a removal or role change. Many at once may mean the member lists are wrong.',
  },
  'notification.remittance_failure_unrecorded': {
    happened: "A supplier's paid email was given up, but that couldn't be written into its organisation's audit log.",
    broke: "The audit log won't show that this supplier was never emailed about its payment.",
    next: 'Tell the organisation the supplier was not emailed. If it repeats, check the database.',
  },
  'notification.remittance_unrecorded': {
    happened:
      "A supplier was emailed that it was paid, but the email couldn't be written into its organisation's audit log.",
    broke: "The audit log won't show this email; the email itself went out.",
    next: 'Nothing is sent again. If it repeats, check the database; the API log names the payment.',
  },
  'notification.run_failed': {
    happened: 'The run that sends email notices stopped early.',
    broke: 'Notices it had not sent are waiting and are not lost.',
    next: 'A later run picks them up once their hold runs out. If it repeats, check the database.',
  },
  'notifications.notice_sweep_failed': {
    happened: 'The hourly clean-up of old notices failed.',
    broke: 'Some notices already sent or given up were kept past their time this run.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'operator.database_unavailable': {
    happened: 'An operator job could not reach the database.',
    broke: 'The job stopped before doing anything, so nothing was changed.',
    next: 'Check the database is up and reachable, then run the job again.',
  },
  'operator.chain_recovery_refused': {
    happened: "An organisation's audit chain recovery plan was refused.",
    broke:
      'Nothing was changed, and the organisation stays on hold: its copy cannot mend the chain with original records.',
    next: "Read the reason and the plan's file in the evidence store, then follow playbook H.",
  },
  'operator.chain_rebase_shorter': {
    happened: 'A rebase is accepting an audit chain shorter than the point it was last trusted at.',
    broke: 'The events past the new end are given up for good. The line says how many.',
    next: 'Check the incident expected that loss. If not, find where those events went before trusting the chain.',
  },
  'operator.chain_rebase_refused': {
    happened: "The operator's job refused to move an audit chain's trusted point on.",
    broke: 'Nothing was changed. The chain still holds its point, fails its own check, or the store was unreadable.',
    next: 'Read the reason in the line. A chain failing its own check needs playbook H, not a rebase.',
  },
  'operator.chain_restore_refused': {
    happened: "An organisation's audit chain repair was refused or rolled back.",
    broke: 'Nothing was changed, and the organisation stays on hold.',
    next: 'Read the reason in the line. If the plan changed, make a new one, then follow playbook H.',
  },
  'operator.chain_restored_short_of_anchor': {
    happened:
      "An organisation's audit chain was repaired from a copy holding only some lost events; it ends before its last trusted point.",
    broke: 'Later events are still missing: the anchor check keeps alarming and the organisation stays on hold.',
    next: "Once the rest is accepted as lost, run the chain's rebase (playbook H).",
  },
  'operator.chain_restored_rebase_needed': {
    happened: "An organisation's audit chain was repaired by taking away or replacing records the app saw.",
    broke: 'Copies of the app still hold the old end of the chain, so they keep alarming and holding the organisation.',
    next: 'Run the rebase this line names, after this repair (playbook H), then clear the hold.',
  },
  'operator.state_recovery_refused': {
    happened: "A recovery plan for an organisation's tampered records was refused.",
    broke:
      'Nothing was changed, and the organisation stays on hold: its copy cannot put those records back as they were.',
    next: "Read the reason and the plan's file in the evidence store, then follow playbook H.",
  },
  'operator.state_restore_refused': {
    happened: "An organisation's tampered records repair was refused or rolled back.",
    broke: 'Nothing was changed, and the organisation stays on hold.',
    next: 'Read the reason in the line. If a table was busy, run it again; if the plan changed, make a new one. Then follow playbook H.',
  },
  'operator.done_before': {
    happened: 'An operator job was asked to do something already done.',
    broke: 'Nothing was changed: an earlier run with the same ID, named in the line, already did it.',
    next: "Nothing to fix. The earlier run's own lines say how it ended. Don't leave the finished request on the job.",
  },
  'operator.export_unwritten': {
    happened: "An export of an organisation's or a person's log for a case was recorded, but its file was not saved.",
    broke: 'It is on record and its admins or the person can see it, but there is no file yet.',
    next: "Run the job again with the same request file. If records can't be verified again, treat it as a security issue.",
  },
  'operator.failed': {
    happened: 'An operator job stopped on an unexpected error.',
    broke: 'Its work most likely did not happen, though a connection lost at the very end may have saved it.',
    next: 'Check the database, then re-run the same request file: it says if it was done. Check a new organisation was not made before typing it again.',
  },
  'operator.not_witnessed': {
    happened: 'An operator job made its change but could not write its audit chain heads to the witness store.',
    broke: 'The change is saved, but no other copy can yet tell if it is cut out of the log.',
    next: 'Check the witness store on Azure, then run the same request file again.',
  },
  'operator.handoff_notice_failed': {
    happened: 'A pause or resume of payments to the bank was recorded, but one organisation was not told.',
    broke:
      'That organisation has no audit log entry for it yet and its admins got no email; the pause or resume holds.',
    next: 'Run the job again with the same request file: it tells only the organisations not told yet.',
  },
  'operator.rebase_not_recorded': {
    happened: "A rebase was written, but its entry on the chain's own audit log was not.",
    broke: "The rebase stands; the chain's owner can't read of it yet.",
    next: 'Run the same request again: it finds the rebase and writes only the entry.',
  },
  'operator.not_recorded': {
    happened: 'An operator job set a witness writer aside but could not record it on the platform audit log.',
    broke: 'The set-aside stands: every copy passes over that writer’s files. Only its record is missing.',
    next: 'Once the database answers, run the same request again to record it.',
  },
  'operator.refused': {
    happened: 'An operator job refused the request it was given.',
    broke:
      'Nothing was changed: the request was wrong or not allowed, such as a missing organisation, too large a range, or records that could not be verified.',
    next: 'Read the problems the log lists, fix the request and run the job again.',
  },
  'operator.restore_check_failed': {
    happened: 'The backup restore drill found the restored copy does not match the live database.',
    broke: "That backup can't be trusted to bring the platform back whole. Nothing was changed on either side.",
    next: 'Read the problems the log lists and check the backups before relying on them.',
  },
  'operator.start_refused': {
    happened: 'An operator job refused to start.',
    broke: 'Nothing was done: its settings, signing keys or database login rights are wrong.',
    next: 'Fix the problems the log lists, then run the job again.',
  },
  'request_expiry.failed': {
    happened: 'A spend request left waiting for approval too long could not be expired.',
    broke: "It still holds part of the agent's budget for now.",
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database and the integrity alarms.',
  },
  'request_expiry.run_failed': {
    happened: 'The list of organisations could not be read, so the expiry of overdue spend requests was skipped.',
    broke: 'No overdue request was expired this run; their budget holds stay for now.',
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database.',
  },
  'request_expiry.unreadable': {
    happened: "An organisation's overdue spend requests could not be looked up.",
    broke: "None of that organisation's overdue requests was expired this run.",
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database.',
  },
  'waiting_rejection.failed': {
    happened: 'A waiting request an admin chose to reject with a policy change could not be rejected.',
    broke: "It stays waiting, still holding part of the agent's budget; its approver can still reject it.",
    next: 'It is tried again in about 5 minutes. If it keeps failing, check the database and the integrity alarms.',
  },
  'waiting_rejection.run_failed': {
    happened:
      'The list of organisations could not be read, so rejecting the requests admins chose to reject with a policy change was skipped.',
    broke: 'Those requests stay waiting a while longer, still holding part of their budgets.',
    next: 'It is tried again in about 5 minutes. If it keeps failing, check the database connection.',
  },
  'waiting_rejection.unreadable': {
    happened: 'The policies whose changes left requests to reject could not be read for one organisation.',
    broke: "That organisation's requests stay waiting for now; nothing was rejected on what could not be read.",
    next: 'It is tried again in about 5 minutes. If it keeps failing, check the integrity alarms for that organisation.',
  },
  'spend_request.capacity_kept': {
    happened: 'A spend request decided or approved about 8 days ago or more ended without giving its amount back.',
    broke: 'That amount stays counted as used until its month and payee window roll over. Nothing was paid.',
    next: 'Nothing for one after a long pause. Many in one organisation may mean tampering: check its alarms.',
  },
  'request_void.failed': {
    happened:
      'A pending spend request could not be cancelled after something it uses was stopped with its requests cancelled.',
    broke: "It stays pending for now, still holding part of the agent's budget.",
    next: 'It is tried again in about 5 minutes. If it keeps failing, check the database and the integrity alarms.',
  },
  'request_void.run_failed': {
    happened:
      'The list of organisations could not be read, so the cancelling of spend requests no longer allowed was skipped.',
    broke: 'No such request was cancelled, and no ended bank consent was recorded, this run.',
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database.',
  },
  'request_void.unreadable': {
    happened: "An organisation's spend requests that are no longer allowed could not be looked up.",
    broke: 'None of them was cancelled this run.',
    next: 'It is tried again at the next run, about 5 minutes later. If it keeps failing, check the database.',
  },
  'provider_events.message_sweep_failed': {
    happened: "The hourly clean-up of the payment partner's old messages failed.",
    broke: "Some of the partner's messages, and refused ones kept as evidence, were kept past their time this run.",
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'security.event_sweep_failed': {
    happened: 'The hourly clean-up of old security records failed.',
    broke: 'Some failed sign-in and too-many-request records were kept past their time this run.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'security.org_events_sweep_crashed': {
    happened: "The daily clean-up of organisations' old security events hit an unexpected error.",
    broke: 'Some events with internet addresses may be kept a little past their keeping time.',
    next: 'The next clean-up runs about an hour later. If it repeats, a developer should look at it.',
  },
  'security.org_events_sweep_failed': {
    happened: "The daily clean-up of organisations' old security events failed for one organisation or for all.",
    broke: 'Those events, with their internet addresses, are kept a little longer.',
    next: 'The next clean-up, about an hour later, takes what was left. If it keeps failing, check the database.',
  },
  'security.events_refused': {
    happened: 'A batch of security counts was refused as badly formed.',
    broke: 'Those counts of failed sign-ins and refused requests were dropped and are lost.',
    next: 'This is a bug: a developer should look at it.',
  },
  'security.events_unaddressed': {
    happened: 'More addresses than the API can track sent failed sign-ins or too many requests in a short time.',
    broke:
      "Some were counted without their address, person, agent or organisation, so they never show on an organisation's security page.",
    next: 'This may be an attack: check the security records and the traffic.',
  },
  'security.events_unwritten': {
    happened: 'The API stopped before all its security counts could be saved.',
    broke: 'Those counts of failed sign-ins and refused requests are lost.',
    next: 'Nothing to do if it is rare. If it repeats, check whether the database is slow when the API stops.',
  },
  'security.events_write_failed': {
    happened: 'Security counts could not be saved to the database.',
    broke: 'They are not in the security records yet; they were kept in memory.',
    next: 'They are tried again a minute later. If it keeps failing, check the database.',
  },
  'security_event_seal.failed': {
    happened: 'The daily seal of the security records could not be made or checked this run.',
    broke: 'A change to them is not caught until the next run, 30 minutes later.',
    next: 'Nothing to do if it is rare. If it repeats, check the database and the audit chains.',
  },
  'security_event_seal.moved': {
    happened: 'A day of the security records changed while it was being sealed.',
    broke:
      'That day and every later one stay unsealed. A closed day never changes: a server clock is far off, or this is tampering.',
    next: "Check the servers' clocks and the database for changes made outside the app.",
  },
  'security_event_seal.run_failed': {
    happened: 'A run of the security records seal stopped early on an error.',
    broke: "Organisations' security records are not sealed or checked until the next run, 30 minutes later.",
    next: 'Nothing to do if it is rare. If it repeats, a developer should find the cause in the log.',
  },
  'money_path.missed': {
    happened:
      "The 15-minute count of one organisation's waiting approvals, unknown payments and held money could not be read.",
    broke: 'That organisation is left out of this count on the dashboard; its payments themselves are not affected.',
    next: 'Nothing to do if it is rare. If it repeats, check the database.',
  },
  'money_path.run_failed': {
    happened:
      'The 15-minute count of waiting approvals, unknown payments and held money stopped: the list of organisations could not be read.',
    broke: 'The dashboard has no new count until a run passes; payments themselves are not affected.',
    next: 'The next run tries again in 15 minutes. If it repeats, check the database.',
  },
  'security_tally.missed': {
    happened: 'The five-minute count of security records could not be read for one organisation, or the shared log.',
    broke: 'Records deleted there are not noticed until a later count, or the day is sealed.',
    next: 'Nothing to do if it is rare. If it repeats, check the database.',
  },
  'security_tally.run_failed': {
    happened:
      'The five-minute count of the security records stopped early: the list of organisations could not be read.',
    broke: "Records deleted in organisations not yet counted are not noticed until the next run, or the day's seal.",
    next: 'The next run tries again in five minutes. If it repeats, check the database.',
  },
  'spend_request.organisation_busy': {
    happened: "An organisation's agents had as many payment requests running as they may, and one waited too long.",
    broke: 'That one was turned away as busy and nothing was saved. Other organisations carried on.',
    next: "Nothing to do if rare. If often, look at what that organisation's agents send or hold.",
  },
  'spend_request.platform_full': {
    happened: 'Agent X was running as many payment requests as it can at once, and one waited too long.',
    broke: 'That one was turned away as busy and nothing was saved. Calm organisations can be slowed meanwhile.',
    next: 'Look at how busy the database is and who sends most. If it keeps coming, it needs more room.',
  },
  'spend_request.supplier_busy': {
    happened: 'Many payment requests to one supplier came at once, and one waited too long for its turn.',
    broke: 'That one was turned away as busy and nothing was saved; the agent was told to send it again.',
    next: "Nothing to do if rare. If often, look at what that organisation's agents send or hold on that supplier.",
  },
  'spend_request.agent_busy': {
    happened: 'An agent sent many payment requests at once, and one waited too long for its turn.',
    broke: 'That one was turned away as busy and nothing was saved; the agent was told to send it again.',
    next: 'Nothing to do if rare. If often, look at how fast the agent sends.',
  },
  'spend_request.agent_cancels_spent': {
    happened: 'An agent tried to cancel a spend request after using up its cancels for the last 24 hours.',
    broke: 'That cancel was refused; the request stays open.',
    next: 'An admin or approver can cancel it. Check why the agent is cancelling so many.',
  },
  'spend_request.notices_unread': {
    happened:
      "A payment request was decided or read, but whether it waits for the bank's approval of its supplier could not be read.",
    broke: 'The answer went without that note; the request and its money are as they were.',
    next: 'Nothing to do if rare: the next read says it. If often, check how busy the database is.',
  },
  'status.change_not_applied': {
    happened: "A record's status change did not stick: the record ended up in a different state from the one decided.",
    broke: 'The action was refused and undone. Something outside the app may be changing the database.',
    next: 'Treat it as possible tampering and follow the incident runbook.',
  },
  'status.unreadable': {
    happened: 'A record held a status the app does not know, or appeared twice.',
    broke: 'The action on it was refused and undone. The record may have been changed outside the app.',
    next: 'Treat it as possible tampering and follow the incident runbook.',
  },
  'suppliers.contacts_unreadable': {
    happened: "A supplier's saved contact details could not be opened.",
    broke: 'The supplier could not be shown or changed, and the person was told its record cannot be trusted.',
    next: 'Check the encryption keys and the integrity alarms; see the runbook.',
  },
  'suppliers.fingerprint_unavailable': {
    happened: 'A new payee was confirmed by the bank link, but could not be finished from this check.',
    broke: 'The payee registration stays open; nothing is lost.',
    next: 'It finishes when the request that sent the account details is sent again. Nothing to do unless it stays open.',
  },
  'suppliers.partner_answer_refused': {
    happened: "The bank link's answer about a new payee was unsafe or unusable.",
    broke: 'The payee registration was marked as failed, and nothing of the answer was kept.',
    next: 'An admin can register the payee again. If it repeats, raise it with the payment partner.',
  },
  'suppliers.partner_page_refused': {
    happened: 'The bank link gave a payee form that is not on its own secure page.',
    broke: 'The person was not sent there and was told the bank link is unavailable.',
    next: 'Check the payment partner settings, and raise it with the partner if it repeats.',
  },
  'suppliers.registration_partner_differs': {
    happened: 'A payee registration was started with a different payment partner from the one now in use.',
    broke: 'It was not checked, and the person was told the bank link is unavailable.',
    next: 'Check the payment partner settings; the payee may need registering again.',
  },
  'suppliers.version_missing': {
    happened: "Part of a supplier's saved history is missing from the database.",
    broke: 'The supplier could not be verified, and the person was told its record cannot be trusted.',
    next: 'Treat it as possible tampering: check the integrity alarms and see the runbook.',
  },
  // Keys are event names (logger.ts's EventName), written out so the logger's import isn't circular.
} as const satisfies Readonly<Record<`${string}.${string}`, PlainWords>>;

/** An event a caller may log as a warning or error. The `log.` ones are the logger's own. */
export type ProblemEvent = Exclude<keyof typeof PLAIN_WORDS, `log.${string}`>;

/** Only reachable past the type, e.g. by a cast: the line still says something useful. */
const NO_WORDS: PlainWords = {
  happened: 'Something went wrong that has no plain words yet.',
  broke: 'What it affects is not written down.',
  next: 'Look up the line in the code and add its words to the catalogue.',
};

/** The three sentences for one line, joined. */
export function saysFor(event: string): string {
  const words: PlainWords = Object.hasOwn(PLAIN_WORDS, event)
    ? PLAIN_WORDS[event as keyof typeof PLAIN_WORDS]
    : NO_WORDS;
  return `${words.happened} ${words.broke} ${words.next}`;
}
