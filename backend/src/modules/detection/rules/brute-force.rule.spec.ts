import { Test } from '@nestjs/testing';
import { DetectionEngine } from '../detection-engine.js';
import { DEFAULT_DETECTION_CONFIG } from '../detection.config.js';
import { DetectionModule } from '../detection.module.js';
import type { AccessEvent } from '../domain/access-event.js';
import { bruteForceRule } from './brute-force.rule.js';

const START = Date.parse('2026-12-10T15:00:00Z');

function failedLogin(
  eventId: string,
  second: number,
  overrides: Partial<AccessEvent> = {},
): AccessEvent {
  return {
    eventId,
    userId: 'user-115',
    timestamp: new Date(START + second * 1000).toISOString(),
    sourceIp: '45.33.22.11',
    location: 'Rusia',
    resource: 'admin-panel',
    action: 'LOGIN',
    status: 'FAILED',
    ...overrides,
  };
}

function failuresAt(...seconds: number[]): AccessEvent[] {
  return seconds.map((second, i) => failedLogin(`evt-${i + 1}`, second));
}

function detect(events: AccessEvent[], config = DEFAULT_DETECTION_CONFIG) {
  return bruteForceRule
    .evaluate(events, config)
    .map((match) => match.event.eventId);
}

describe('bruteForceRule', () => {
  it('alerta HIGH en el 5.º fallo, una sola vez aunque coincidan usuario e IP', () => {
    const events = failuresAt(0, 20, 40, 60, 80);

    expect(bruteForceRule.evaluate(events, DEFAULT_DETECTION_CONFIG)).toEqual([
      {
        event: events[4],
        severity: 'HIGH',
        message:
          'Posible ataque de fuerza bruta detectado: 5 o más intentos de inicio de sesión fallidos en menos de 5 minutos.',
      },
    ]);
  });

  it('alerta por IP: una misma IP contra 5 usuarios distintos', () => {
    const events = [1, 2, 3, 4, 5].map((n) =>
      failedLogin(`evt-${n}`, n * 10, { userId: `user-${n}` }),
    );

    expect(detect(events)).toEqual(['evt-5']);
  });

  it('alerta por usuario: 5 IPs distintas contra una misma cuenta', () => {
    const events = [1, 2, 3, 4, 5].map((n) =>
      failedLogin(`evt-${n}`, n * 10, { sourceIp: `45.33.22.${n}` }),
    );

    expect(detect(events)).toEqual(['evt-5']);
  });

  it('no alerta con 5 fallos sin relación entre sí', () => {
    const events = [1, 2, 3, 4, 5].map((n) =>
      failedLogin(`evt-${n}`, n * 10, {
        userId: `user-${n}`,
        sourceIp: `45.33.22.${n}`,
      }),
    );

    expect(detect(events)).toEqual([]);
  });

  it('no alerta con un FAILED seguido de un SUCCESS', () => {
    expect(
      detect([
        failedLogin('evt-1', 0),
        failedLogin('evt-2', 10, { status: 'SUCCESS' }),
      ]),
    ).toEqual([]);
  });

  it('solo cuenta LOGIN FAILED', () => {
    expect(
      detect([
        ...failuresAt(0, 10, 20, 30),
        failedLogin('evt-5', 40, { status: 'SUCCESS' }),
        failedLogin('evt-6', 50, { action: 'READ' }),
      ]),
    ).toEqual([]);
  });

  it('no alerta con 4 fallos en menos de 5 minutos', () => {
    expect(detect(failuresAt(0, 20, 40, 60))).toEqual([]);
  });

  it('no alerta con 5 fallos repartidos en más de 5 minutos', () => {
    expect(detect(failuresAt(0, 100, 200, 300, 400))).toEqual([]);
  });

  it('alerta si el 5.º fallo llega a los 300 segundos exactos', () => {
    expect(detect(failuresAt(0, 10, 20, 30, 300))).toEqual(['evt-5']);
  });

  it('no alerta si el 5.º fallo llega a los 301 segundos', () => {
    expect(detect(failuresAt(0, 10, 20, 30, 301))).toEqual([]);
  });

  it('genera una sola alerta con una ráfaga de 8 fallos', () => {
    expect(detect(failuresAt(0, 10, 20, 30, 40, 50, 60, 70))).toEqual([
      'evt-5',
    ]);
  });

  it('genera dos alertas con dos ráfagas separadas', () => {
    expect(
      detect(failuresAt(0, 10, 20, 30, 40, 3600, 3610, 3620, 3630, 3640)),
    ).toEqual(['evt-5', 'evt-10']);
  });

  it('genera dos alertas si la IP y el usuario llegan a 5 en eventos distintos', () => {
    expect(
      detect([
        failedLogin('evt-1', 0, { userId: 'user-999' }),
        failedLogin('evt-2', 10),
        failedLogin('evt-3', 20),
        failedLogin('evt-4', 30),
        failedLogin('evt-5', 40),
        failedLogin('evt-6', 50),
      ]),
    ).toEqual(['evt-5', 'evt-6']);
  });

  it('usa los umbrales de la configuración', () => {
    const config = {
      ...DEFAULT_DETECTION_CONFIG,
      bruteForce: { minFailedAttempts: 3, windowSeconds: 60 },
    };

    expect(detect(failuresAt(0, 30, 60), config)).toEqual(['evt-3']);
    expect(detect(failuresAt(0, 30, 61), config)).toEqual([]);
  });

  it('está registrada en DetectionModule y detecta con eventos desordenados', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [DetectionModule],
    }).compile();

    const alerts = moduleRef
      .get(DetectionEngine)
      .analyze(failuresAt(0, 20, 40, 60, 80).reverse());

    expect(alerts).toEqual([
      expect.objectContaining({
        eventId: 'evt-5',
        userId: 'user-115',
        scenario: 'BRUTE_FORCE',
        severity: 'HIGH',
      }),
    ]);
  });
});
