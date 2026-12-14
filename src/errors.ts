import { Data } from "effect";

export class AuthError extends Data.TaggedError("AuthError")<{
  readonly message: string;
}> {}

export class ValidationError extends Data.TaggedError("ValidationError")<{
  readonly message: string;
}> {}

export class BudgetExceededError extends Data.TaggedError("BudgetExceededError")<{
  readonly message: string;
  readonly requestedCu: number;
  readonly remainingCu: number;
  readonly perJobCapCu: number;
}> {}

export class ConcurrencyLimitError extends Data.TaggedError("ConcurrencyLimitError")<{
  readonly message: string;
  readonly activeJobId: string;
}> {}

export class SecurityViolationError extends Data.TaggedError("SecurityViolationError")<{
  readonly message: string;
}> {}

export class NotFoundError extends Data.TaggedError("NotFoundError")<{
  readonly message: string;
}> {}

export class CommandError extends Data.TaggedError("CommandError")<{
  readonly message: string;
  readonly exitCode?: number;
}> {}

export class StorageError extends Data.TaggedError("StorageError")<{
  readonly message: string;
}> {}

export type BrokerError =
  | AuthError
  | ValidationError
  | BudgetExceededError
  | ConcurrencyLimitError
  | SecurityViolationError
  | NotFoundError
  | CommandError
  | StorageError;
