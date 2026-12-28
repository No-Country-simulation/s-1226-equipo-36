import type { EventValidationCode } from '../event-validation.types.js';

export interface ExpectedValidationError {
  field: string;
  code: EventValidationCode;
}

export interface InvalidEventFixture {
  caseId: string;
  payload: Record<string, unknown>;
  expectedErrors: ExpectedValidationError[];
}

/**
 * Fixtures propios basados en los 6 payloads de data/output/dataset_invalid.json.
 * El dataset oficial no trae el error esperado, por eso lo mapeamos acá.
 */
export const invalidEventFixtures: InvalidEventFixture[] = [
  {
    caseId: 'evt-inv-001',
    payload: {
      eventId: 'evt-inv-001',
      userId: 'user-101',
      timestamp: '2026-12-10T14:30:00Z',
      location: 'Colombia',
      resource: 'dashboard',
      action: 'LOGIN',
      status: 'SUCCESS',
    },
    expectedErrors: [{ field: 'sourceIp', code: 'MISSING_FIELD' }],
  },
  {
    caseId: 'evt-inv-002',
    payload: {
      eventId: 'evt-inv-002',
      userId: 'user-102',
      timestamp: '2026-12-10T14:31:00Z',
      sourceIp: '999.999.1.1',
      location: 'Perú',
      resource: 'dashboard',
      action: 'LOGIN',
      status: 'SUCCESS',
    },
    expectedErrors: [{ field: 'sourceIp', code: 'INVALID_IP' }],
  },
  {
    caseId: 'evt-inv-003',
    payload: {
      eventId: 'evt-inv-003',
      userId: 'user-103',
      timestamp: '10-12-2026 14:32:00',
      sourceIp: '190.24.112.8',
      location: 'Chile',
      resource: 'cloud-storage',
      action: 'READ',
      status: 'SUCCESS',
    },
    expectedErrors: [{ field: 'timestamp', code: 'INVALID_TIMESTAMP' }],
  },
  {
    caseId: 'evt-inv-004',
    payload: {
      eventId: 'evt-inv-004',
      userId: 'user-104',
      timestamp: '2026-12-10T14:33:00Z',
      sourceIp: '190.24.112.9',
      location: 'Argentina',
      resource: 'billing-service',
      action: 'DROP_TABLE',
      status: 'SUCCESS',
    },
    expectedErrors: [{ field: 'action', code: 'INVALID_ACTION' }],
  },
  {
    caseId: 'evt-inv-005',
    payload: {
      eventId: 'evt-inv-005',
      userId: 'user-105',
      timestamp: '2026-12-10T14:34:00Z',
      sourceIp: '190.24.112.10',
      location: 'México',
      resource: 'user-profile',
      action: 'LOGIN',
      status: 'PENDING',
    },
    expectedErrors: [{ field: 'status', code: 'INVALID_STATUS' }],
  },
  {
    caseId: 'evt-inv-006',
    payload: {
      eventId: 'evt-inv-006',
      userId: 'user-106',
      timestamp: '2026-12-10T14:35:00Z',
      sourceIp: '190.24.112.11',
      location: 'Colombia',
      resource: 'dashboard',
      action: 'LOGIN',
      status: 'SUCCESS',
      isAttack: true,
    },
    expectedErrors: [{ field: 'isAttack', code: 'UNKNOWN_FIELD' }],
  },
];
