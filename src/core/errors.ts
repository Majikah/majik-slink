// ─── Error types ─────────────────────────────────────────────────────────────

/** Base class for errors raised by the Majik SLink package. */
export class MajikSLinkError extends Error {
  constructor(
    message: string,
    public readonly cause?: unknown,
  ) {
    super(message);
    this.name = "MajikSLinkError";
  }
}

/** Invalid URL, identifier, claim, query policy, or workflow-state input. */
export class MajikSLinkValidationError extends MajikSLinkError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = "MajikSLinkValidationError";
  }
}

/** Signing could not be completed, for example because a key is locked or absent. */
export class MajikSLinkSigningError extends MajikSLinkError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = "MajikSLinkSigningError";
  }
}

/** JSON/Base64/bundle serialization or parsing failed. */
export class MajikSLinkSerializationError extends MajikSLinkError {
  constructor(message: string, cause?: unknown) {
    super(message, cause);
    this.name = "MajikSLinkSerializationError";
  }
}
