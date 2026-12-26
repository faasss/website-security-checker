import { Actor, log } from 'apify';
import { checkUrl } from './checker.js';

// Pay-per-event: one "result-checked" event per dataset row, charged through
// Actor.pushData(item, eventName). The synthetic "apify-actor-start" event is
// charged automatically by the platform and must NOT be charged in code.
// In Apify Console, define the custom event "result-checked" as the primary
// event and remove "apify-default-dataset-item" so rows are not charged twice.
const EVENT_NAME = 'result-checked';

await Actor.init();

try {
    const input = (await Actor.getInput()) ?? {};
    const rawUrls = Array.isArray(input.urls) ? input.urls : [];
    const urls = rawUrls
        .map((u) => (typeof u === 'string' ? u : u?.url))
        .filter((u) => typeof u === 'string' && u.trim())
        .slice(0, 100);
    const timeoutMs = Math.min(Math.max((input.timeoutSecs ?? 10) * 1000, 1000), 60000);
    const maxConcurrency = Math.min(Math.max(input.maxConcurrency ?? 5, 1), 20);

    if (!urls.length) {
        log.warning('No URLs provided in input.urls - nothing to check.');
        await Actor.exit();
    }

    log.info(`Checking ${urls.length} URL(s), concurrency ${maxConcurrency}, timeout ${timeoutMs} ms.`);

    let index = 0;
    let limitReached = false;
    async function worker() {
        while (index < urls.length && !limitReached) {
            const url = urls[index++];
            const result = await checkUrl(url, { timeoutMs });
            // Rows that never ran a check (malformed input) are free.
            // Rows where a real request was made are charged, even on error.
            const chargeResult = result.errorCode === 'INVALID_INPUT'
                ? await Actor.pushData(result)
                : await Actor.pushData(result, EVENT_NAME);
            if (chargeResult?.eventChargeLimitReached) {
                limitReached = true;
                log.warning('Charge limit reached - stopping.');
            }
        }
    }
    await Promise.all(Array.from({ length: Math.min(maxConcurrency, urls.length) }, worker));
    log.info('Done.');
} catch (err) {
    log.exception(err, 'Actor failed');
    throw err;
} finally {
    await Actor.exit();
}
