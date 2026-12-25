/** Listeners probed in one request. Each listener is several handshakes. */
export const BATCH_SIZE = 8;

/** Public demonstration. A /24, not an open internet scanner. */
export const HOSTED_MAX_HOSTS = 256;

/** On-network container and the shell collector. A /20 is 4,096 addresses. */
export const ESTATE_MAX_HOSTS = 4096;

export function hostCap(allowPrivate: boolean): number {
  return allowPrivate ? ESTATE_MAX_HOSTS : HOSTED_MAX_HOSTS;
}

export const ATTESTATION =
  "The operator confirmed this is a benign TLS assessment. The commands are the ones on the Method page. HNDL stores that statement. It does not verify authorization.";
