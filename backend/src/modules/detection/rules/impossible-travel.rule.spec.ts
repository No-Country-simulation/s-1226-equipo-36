import { Test } from '@nestjs/testing';
import { DetectionEngine } from '../detection-engine.js';
import { DEFAULT_DETECTION_CONFIG } from '../detection.config.js';
import { DetectionModule } from '../detection.module.js';
import type { AccessEvent } from '../domain/access-event.js';
import { impossibleTravelRule } from './impossible-travel.rule.js';

function login(
  eventId: string,
  location: string,
  time: string,
  overrides: Partial<AccessEvent> = {},
): AccessEvent {
  return {
    eventId,
    userId: 'user-202',
    timestamp: `2026-12-10T${time}Z`,
    sourceIp: '181.45.90.12',
    location,
    resource: 'cloud-storage',
    action: 'LOGIN',
    status: 'SUCCESS',
    ...overrides,
  };
}

function detect(events: AccessEvent[], config = DEFAULT_DETECTION_CONFIG) {
  return impossibleTravelRule
    .evaluate(events, config)
    .map((match) => match.event.eventId);
}

describe('impossibleTravelRule', () => {
  it('alerta HIGH en el segundo login: Argentina 10:00 y Japón 10:25', () => {
    const first = login('evt-201', 'Argentina', '10:00:00');
    const second = login('evt-202', 'Japón', '10:25:00');

    const matches = impossibleTravelRule.evaluate(
      [first, second],
      DEFAULT_DETECTION_CONFIG,
    );

    expect(matches).toEqual([
      {
        event: second,
        severity: 'HIGH',
        message:
          'Acceso geográfico inusual: autenticación exitosa desde ubicaciones distintas en un intervalo de tiempo imposible.',
      },
    ]);
  });

  it('no alerta con dos SUCCESS desde el mismo país', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00'),
        login('evt-2', 'Argentina', '10:25:00'),
      ]),
    ).toEqual([]);
  });

  it('ignora un FAILED desde otro país', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00'),
        login('evt-2', 'Japón', '10:10:00', { status: 'FAILED' }),
        login('evt-3', 'Argentina', '10:20:00'),
      ]),
    ).toEqual([]);
  });

  it('un FAILED en el medio no oculta el viaje', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00'),
        login('evt-2', 'Argentina', '10:10:00', { status: 'FAILED' }),
        login('evt-3', 'Japón', '10:20:00'),
      ]),
    ).toEqual(['evt-3']);
  });

  it('no mezcla eventos de usuarios distintos', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00', { userId: 'user-1' }),
        login('evt-2', 'Japón', '10:10:00', { userId: 'user-2' }),
      ]),
    ).toEqual([]);
  });

  it('no alerta Colombia y Chile con 4 horas de diferencia', () => {
    expect(
      detect([
        login('evt-1', 'Colombia', '10:00:00'),
        login('evt-2', 'Chile', '14:00:00'),
      ]),
    ).toEqual([]);
  });

  it('alerta con 7199 segundos de diferencia', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00'),
        login('evt-2', 'Japón', '11:59:59'),
      ]),
    ).toEqual(['evt-2']);
  });

  it('no alerta con 7200 segundos exactos', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00'),
        login('evt-2', 'Japón', '12:00:00'),
      ]),
    ).toEqual([]);
  });

  it('genera dos alertas con A, B, A: una por cada viaje', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00'),
        login('evt-2', 'Japón', '10:25:00'),
        login('evt-3', 'Argentina', '10:50:00'),
      ]),
    ).toEqual(['evt-2', 'evt-3']);
  });

  it('genera una sola alerta con A, B, B: el usuario viajó una vez', () => {
    expect(
      detect([
        login('evt-1', 'Argentina', '10:00:00'),
        login('evt-2', 'Japón', '10:25:00'),
        login('evt-3', 'Japón', '10:50:00'),
      ]),
    ).toEqual(['evt-2']);
  });

  it('usa la ventana de tiempo de la configuración', () => {
    const events = [
      login('evt-1', 'Argentina', '10:00:00'),
      login('evt-2', 'Japón', '10:25:00'),
    ];

    expect(
      detect(events, {
        ...DEFAULT_DETECTION_CONFIG,
        impossibleTravel: { windowSeconds: 600 },
      }),
    ).toEqual([]);
  });

  it('está registrada en DetectionModule', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [DetectionModule],
    }).compile();

    const alerts = moduleRef
      .get(DetectionEngine)
      .analyze([
        login('evt-201', 'Argentina', '10:00:00'),
        login('evt-202', 'Japón', '10:25:00'),
      ]);

    expect(alerts).toEqual([
      expect.objectContaining({
        eventId: 'evt-202',
        userId: 'user-202',
        scenario: 'IMPOSSIBLE_TRAVEL',
        severity: 'HIGH',
      }),
    ]);
  });
});
