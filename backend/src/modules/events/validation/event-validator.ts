import { isIP } from 'node:net';
import { DEFAULT_ACTIONS, DEFAULT_STATUSES, EVENT_FIELDS } from './event-validation.types.js';
import type {
  EventField,
  EventValidationCode,
  EventValidationError,
  EventValidationOptions,
  EventValidationResult,
  EventsValidationResult,
  ValidatedEvent,
} from './event-validation.types.js';

const ALLOWED_FIELDS: ReadonlySet<string> = new Set(EVENT_FIELDS);

// Por defecto: YYYY-MM-DDTHH:mm:ssZ (ISO-8601 UTC con sufijo Z, sin milisegundos).
const TIMESTAMP_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOwn(record: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(record, key);
}

function getEventIdForError(raw: unknown): string | undefined {
  if (!isRecord(raw)) {
    return undefined;
  }

  const eventId = raw.eventId;
  return typeof eventId === 'string' && eventId.trim().length > 0
    ? eventId
    : undefined;
}

function isValidTimestamp(value: string): boolean {
  const match = TIMESTAMP_PATTERN.exec(value);

  if (!match) {
    return false;
  }

  const [, year, month, day, hour, minute, second] = match.map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);

  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day &&
    date.getUTCHours() === hour &&
    date.getUTCMinutes() === minute &&
    date.getUTCSeconds() === second
  );
}

function eventErrorMessage(field: string, code: EventValidationCode): string {
  switch (code) {
    case 'MISSING_FIELD':
      return `El campo ${field} es obligatorio`;
    case 'INVALID_TYPE':
      return `El campo ${field} debe ser un string no vacío`;
    case 'INVALID_IP':
      return 'sourceIp no es una dirección IP válida';
    case 'INVALID_TIMESTAMP':
      return 'timestamp no es una fecha ISO-8601 UTC válida con sufijo Z';
    case 'INVALID_ACTION':
      return 'action no pertenece al catálogo permitido';
    case 'INVALID_STATUS':
      return 'status no pertenece al catálogo permitido';
    case 'UNKNOWN_FIELD':
      return `El campo ${field} no está permitido`;
    case 'INVALID_REQUEST':
      return 'El evento debe ser un objeto JSON';
  }
}

export function validateEvent(
  raw: unknown,
  options: EventValidationOptions = {},
): EventValidationResult {
  const index = options.index ?? 0;
  const actions = options.actions ?? DEFAULT_ACTIONS;
  const statuses = options.statuses ?? DEFAULT_STATUSES;

  if (!isRecord(raw)) {
    return {
      valid: false,
      errors: [
        {
          index,
          field: 'event',
          code: 'INVALID_REQUEST',
          message: eventErrorMessage('event', 'INVALID_REQUEST'),
        },
      ],
    };
  }

  const errors: EventValidationError[] = [];
  const eventId = getEventIdForError(raw);
  const event: Partial<Record<EventField, string>> = {};

  const addError = (field: string, code: EventValidationCode): void => {
    const error: EventValidationError = eventId
      ? {
          index,
          eventId,
          field,
          code,
          message: eventErrorMessage(field, code),
        }
      : {
          index,
          field,
          code,
          message: eventErrorMessage(field, code),
        };

    errors.push(error);
  };

  for (const field of EVENT_FIELDS) {
    if (!hasOwn(raw, field) || raw[field] === undefined) {
      addError(field, 'MISSING_FIELD');
      continue;
    }

    const value = raw[field];

    if (typeof value !== 'string' || value.trim().length === 0) {
      addError(field, 'INVALID_TYPE');
      continue;
    }

    if (field === 'timestamp' && !isValidTimestamp(value)) {
      addError(field, 'INVALID_TIMESTAMP');
      continue;
    }

    if (field === 'sourceIp' && isIP(value) === 0) {
      addError(field, 'INVALID_IP');
      continue;
    }

    if (field === 'action' && !actions.includes(value)) {
      addError(field, 'INVALID_ACTION');
      continue;
    }

    if (field === 'status' && !statuses.includes(value)) {
      addError(field, 'INVALID_STATUS');
      continue;
    }

    event[field] = value;
  }

  for (const key of Object.keys(raw)) {
    if (!ALLOWED_FIELDS.has(key)) {
      addError(key, 'UNKNOWN_FIELD');
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: [],
    event: event as ValidatedEvent,
  };
}

export function validateEvents(
  rawEvents: unknown,
  options: Omit<EventValidationOptions, 'index'> = {},
): EventsValidationResult {
  if (!Array.isArray(rawEvents)) {
    return {
      valid: false,
      errors: [
        {
          index: 0,
          field: 'events',
          code: 'INVALID_REQUEST',
          message: 'events debe ser un array',
        },
      ],
      events: [],
    };
  }

  const errors: EventValidationError[] = [];
  const events: ValidatedEvent[] = [];

  rawEvents.forEach((raw, index) => {
    const result = validateEvent(raw, { ...options, index });

    if (result.valid && result.event) {
      events.push(result.event);
    }

    errors.push(...result.errors);
  });

  return {
    valid: errors.length === 0,
    errors,
    events,
  };
}
