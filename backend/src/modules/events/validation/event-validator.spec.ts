import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ACTIONS, DEFAULT_STATUSES } from './event-validation.types.js';
import { validateEvent, validateEvents } from './event-validator.js';
import { invalidEventFixtures } from './fixtures/invalid-event-fixtures.js';

const validEvent = {
  eventId: 'evt-0001',
  userId: 'user-101',
  timestamp: '2026-12-10T14:30:00Z',
  sourceIp: '190.24.112.8',
  location: 'Colombia',
  resource: 'dashboard',
  action: 'LOGIN',
  status: 'SUCCESS',
};

describe('validateEvent', () => {
  it('acepta un evento válido con los valores por defecto', () => {
    const result = validateEvent(validEvent);

    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.event).toEqual(validEvent);
  });

  it('acepta IPv6 en sourceIp', () => {
    const result = validateEvent({
      ...validEvent,
      sourceIp: '2001:db8::1',
    });

    expect(result.valid).toBe(true);
  });

  for (const fixture of invalidEventFixtures) {
    it(`rechaza ${fixture.caseId} con el error esperado`, () => {
      const result = validateEvent(fixture.payload);

      expect(result.valid).toBe(false);
      expect(result.errors.map(({ field, code }) => ({ field, code }))).toEqual(
        fixture.expectedErrors,
      );
      expect(result.errors.every((error) => error.index === 0)).toBe(true);
      expect(result.errors[0]?.eventId).toBe(fixture.caseId);
    });
  }

  it('rechaza un campo vacío o que no es string con INVALID_TYPE', () => {
    const empty = validateEvent({
      ...validEvent,
      eventId: 'evt-type-1',
      userId: '',
    });
    const nullValue = validateEvent({
      ...validEvent,
      eventId: 'evt-type-2',
      status: null,
    });

    expect(empty.errors.map(({ field, code }) => ({ field, code }))).toEqual([
      { field: 'userId', code: 'INVALID_TYPE' },
    ]);
    expect(nullValue.errors.map(({ field, code }) => ({ field, code }))).toEqual(
      [{ field: 'status', code: 'INVALID_TYPE' }],
    );
  });

  it('rechaza un timestamp con fecha inexistente o sin sufijo Z', () => {
    const invalidDay = validateEvent({
      ...validEvent,
      eventId: 'evt-ts-1',
      timestamp: '2026-02-30T14:30:00Z',
    });
    const withoutZ = validateEvent({
      ...validEvent,
      eventId: 'evt-ts-2',
      timestamp: '2026-12-10T14:30:00',
    });

    expect(invalidDay.errors.map(({ code }) => code)).toEqual([
      'INVALID_TIMESTAMP',
    ]);
    expect(withoutZ.errors.map(({ code }) => code)).toEqual([
      'INVALID_TIMESTAMP',
    ]);
  });

  it('permite configurar los catálogos de action y status', () => {
    const event = {
      ...validEvent,
      eventId: 'evt-config-1',
      action: 'ARCHIVE',
      status: 'PENDING',
    };
    const withDefaults = validateEvent(event);
    const withCustomCatalogs = validateEvent(event, {
      actions: ['ARCHIVE'],
      statuses: ['PENDING'],
    });

    expect(withDefaults.errors.map(({ code }) => code)).toEqual([
      'INVALID_ACTION',
      'INVALID_STATUS',
    ]);
    expect(withCustomCatalogs.valid).toBe(true);
    expect(DEFAULT_ACTIONS).toEqual(['LOGIN', 'READ', 'WRITE', 'DELETE']);
    expect(DEFAULT_STATUSES).toEqual(['SUCCESS', 'FAILED']);
  });

  it('rechaza un evento que no es un objeto JSON', () => {
    const result = validateEvent(null);

    expect(result.valid).toBe(false);
    expect(result.errors).toEqual([
      expect.objectContaining({
        index: 0,
        field: 'event',
        code: 'INVALID_REQUEST',
      }),
    ]);
  });
});

describe('validateEvents', () => {
  it('devuelve todos los errores con el index y eventId del lote', () => {
    const result = validateEvents([
      validEvent,
      {
        ...validEvent,
        eventId: 'evt-0002',
        sourceIp: '999.999.1.1',
        status: 'PENDING',
        isAttack: true,
      },
    ]);

    expect(result.valid).toBe(false);
    expect(result.events).toEqual([validEvent]);
    expect(result.errors).toEqual([
      expect.objectContaining({
        index: 1,
        eventId: 'evt-0002',
        field: 'sourceIp',
        code: 'INVALID_IP',
      }),
      expect.objectContaining({
        index: 1,
        eventId: 'evt-0002',
        field: 'status',
        code: 'INVALID_STATUS',
      }),
      expect.objectContaining({
        index: 1,
        eventId: 'evt-0002',
        field: 'isAttack',
        code: 'UNKNOWN_FIELD',
      }),
    ]);
  });

  it('rechaza un lote que no es un array con INVALID_REQUEST', () => {
    const result = validateEvents({ events: [validEvent] });

    expect(result.valid).toBe(false);
    expect(result.events).toEqual([]);
    expect(result.errors).toEqual([
      expect.objectContaining({
        index: 0,
        field: 'events',
        code: 'INVALID_REQUEST',
      }),
    ]);
  });

  it('acepta todos los eventos del dataset actual sin falsos rechazos', () => {
    const datasetPath = new URL(
      '../../../../../data/output/dataset_events.json',
      import.meta.url,
    );
    const events: unknown = JSON.parse(readFileSync(datasetPath, 'utf8'));
    const result = validateEvents(events);

    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.events).toHaveLength(Array.isArray(events) ? events.length : 0);
  });

  it('rechaza los 6 payloads oficiales de dataset_invalid.json con index y eventId', () => {
    const datasetPath = new URL(
      '../../../../../data/output/dataset_invalid.json',
      import.meta.url,
    );
    const payloads = JSON.parse(readFileSync(datasetPath, 'utf8')) as Array<
      Record<string, unknown>
    >;
    const result = validateEvents(payloads);

    expect(payloads).toHaveLength(invalidEventFixtures.length);
    expect(result.valid).toBe(false);
    expect(result.events).toEqual([]);
    expect(result.errors).toHaveLength(payloads.length);
    expect(
      result.errors.map(({ index, eventId, field, code }) => ({
        index,
        eventId,
        field,
        code,
      })),
    ).toEqual([
      {
        index: 0,
        eventId: 'evt-inv-001',
        field: 'sourceIp',
        code: 'MISSING_FIELD',
      },
      {
        index: 1,
        eventId: 'evt-inv-002',
        field: 'sourceIp',
        code: 'INVALID_IP',
      },
      {
        index: 2,
        eventId: 'evt-inv-003',
        field: 'timestamp',
        code: 'INVALID_TIMESTAMP',
      },
      {
        index: 3,
        eventId: 'evt-inv-004',
        field: 'action',
        code: 'INVALID_ACTION',
      },
      {
        index: 4,
        eventId: 'evt-inv-005',
        field: 'status',
        code: 'INVALID_STATUS',
      },
      {
        index: 5,
        eventId: 'evt-inv-006',
        field: 'isAttack',
        code: 'UNKNOWN_FIELD',
      },
    ]);
  });
});
