export const EVENT_FIELDS = [
  'eventId',
  'userId',
  'timestamp',
  'sourceIp',
  'location',
  'resource',
  'action',
  'status',
] as const;

export type EventField = (typeof EVENT_FIELDS)[number];

export const DEFAULT_ACTIONS = ['LOGIN', 'READ', 'WRITE', 'DELETE'] as const;

export const DEFAULT_STATUSES = ['SUCCESS', 'FAILED'] as const;

export type EventValidationCode =
  | 'MISSING_FIELD'
  | 'INVALID_TYPE'
  | 'INVALID_IP'
  | 'INVALID_TIMESTAMP'
  | 'INVALID_ACTION'
  | 'INVALID_STATUS'
  | 'UNKNOWN_FIELD'
  | 'INVALID_REQUEST';

export interface EventValidationError {
  index: number;
  eventId?: string;
  field: string;
  code: EventValidationCode;
  message: string;
}

export interface ValidatedEvent {
  eventId: string;
  userId: string;
  timestamp: string;
  sourceIp: string;
  location: string;
  resource: string;
  action: string;
  status: string;
}

export interface EventValidationOptions {
  index?: number;
  actions?: readonly string[];
  statuses?: readonly string[];
}

export interface EventValidationResult {
  valid: boolean;
  errors: EventValidationError[];
  event?: ValidatedEvent;
}

export interface EventsValidationResult {
  valid: boolean;
  errors: EventValidationError[];
  events: ValidatedEvent[];
}
