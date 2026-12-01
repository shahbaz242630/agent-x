// The organisation's trade licence number (Phase 5 slice 5B3c; plan F6,
// P5-6): v2.2 of the UAE Open Finance standard puts the payer's on every
// payment under a long-lived consent. Kept as the admin entered it, held to
// 0125's own check: letters, digits, '-' and '/', 1 to 40 characters,
// starting with a letter or digit. Broad on purpose: each emirate and free
// zone writes its own differently (`1234567`, `CN-1234567`, `DMCC-30412`),
// and the bank, which knows the business, is the one that checks it.

/** The most characters a trade licence number may have: 0125's own limit. */
export const TRADE_LICENCE_MOST = 40;

/** 0125's check on a number, as a pattern: the API's schema holds a number to it before anything is asked. */
const TRADE_LICENCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9/-]{0,39}$/;

/** Whether the text is a trade licence number Agent X keeps. */
export const isTradeLicence = (text: string): boolean => TRADE_LICENCE_PATTERN.test(text);
