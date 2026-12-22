import { Test } from '@nestjs/testing';
import { DetectionEngine } from './detection-engine.js';
import { DetectionModule } from './detection.module.js';
import { DEFAULT_DETECTION_CONFIG } from './detection.config.js';
import type { DetectionConfig } from './detection.config.js';
import type { AccessEvent } from './domain/access-event.js';
import type { DetectionRule } from './rules/detection-rule.js';

const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function event(overrides: Partial<AccessEvent> = {}): AccessEvent {
  return {
    eventId: 'evt-001',
    userId: 'user-101',
    timestamp: '2026-12-10T14:00:00Z',
    sourceIp: '190.24.112.8',
    location: 'Colombia',
    resource: 'dashboard',
    action: 'LOGIN',
    status: 'SUCCESS',
    ...overrides,
  };
}


// No es la regla real (esa es HU-MOT-05).
const exampleRule: DetectionRule = {
  id: 'UNUSUAL_HOURS',
  name: 'Ejemplo: SUCCESS en la franja restringida',
  evaluate: (events, config) => {
    const { fromHourUtc, toHourUtc } = config.unusualHours;
    return events
      .filter((e) => e.status === 'SUCCESS')
      .filter((e) => {
        const hour = new Date(e.timestamp).getUTCHours();
        return hour >= fromHourUtc && hour <= toHourUtc;
      })
      .map((e) => ({
        event: e,
        severity: 'MEDIUM' as const,
        message: 'Actividad en horario atípico',
      }));
  },
};


const failedLoginRule: DetectionRule = {
  id: 'BRUTE_FORCE',
  name: 'Prueba: cada LOGIN FAILED',
  evaluate: (events) =>
    events
      .filter((e) => e.action === 'LOGIN' && e.status === 'FAILED')
      .map((e) => ({ event: e, severity: 'HIGH' as const, message: 'Fallo' })),
};

describe('DetectionEngine', () => {
  it('sin reglas no genera alertas', () => {
    const engine = new DetectionEngine([], DEFAULT_DETECTION_CONFIG);

    expect(engine.analyze([event()])).toEqual([]);
  });

  it('convierte lo que encuentra una regla en una alerta', () => {
    const engine = new DetectionEngine([exampleRule], DEFAULT_DETECTION_CONFIG);
    const nightLogin = event({
      eventId: 'evt-301',
      userId: 'user-303',
      timestamp: '2026-12-10T03:42:00Z',
    });

    const alerts = engine.analyze([event(), nightLogin]);

    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toEqual({
      alertId: expect.stringMatching(UUID_V4),
      eventId: 'evt-301',
      userId: 'user-303',
      scenario: 'UNUSUAL_HOURS',
      severity: 'MEDIUM',
      message: 'Actividad en horario atípico',
      timestamp: '2026-12-10T03:42:00Z',
    });
  });

  it('cada alerta tiene un alertId distinto', () => {
    const engine = new DetectionEngine([exampleRule], DEFAULT_DETECTION_CONFIG);

    const alerts = engine.analyze([
      event({ eventId: 'evt-1', timestamp: '2026-12-10T01:00:00Z' }),
      event({ eventId: 'evt-2', timestamp: '2026-12-10T02:00:00Z' }),
    ]);

    expect(alerts).toHaveLength(2);
    expect(alerts[0].alertId).not.toBe(alerts[1].alertId);
  });

  it('junta las alertas de todas las reglas', () => {
    const engine = new DetectionEngine(
      [exampleRule, failedLoginRule],
      DEFAULT_DETECTION_CONFIG,
    );

    const alerts = engine.analyze([
      event({ eventId: 'evt-1', timestamp: '2026-12-10T03:00:00Z' }),
      event({ eventId: 'evt-2', status: 'FAILED' }),
    ]);

    expect(alerts.map((a) => [a.eventId, a.scenario])).toEqual([
      ['evt-1', 'UNUSUAL_HOURS'],
      ['evt-2', 'BRUTE_FORCE'],
    ]);
  });

  it('pasa a las reglas los eventos ordenados por timestamp y la configuración, sin tocar la lista original', () => {
    const evaluate = vi.fn<DetectionRule['evaluate']>(() => []);
    const spyRule: DetectionRule = {
      id: 'IMPOSSIBLE_TRAVEL',
      name: 'Espía',
      evaluate,
    };
    const engine = new DetectionEngine([spyRule], DEFAULT_DETECTION_CONFIG);
    const later = event({
      eventId: 'evt-2',
      timestamp: '2026-12-10T15:00:00Z',
    });
    const earlier = event({
      eventId: 'evt-1',
      timestamp: '2026-12-10T14:00:00Z',
    });
    const input = [later, earlier];

    engine.analyze(input);

    expect(evaluate).toHaveBeenCalledWith(
      [earlier, later],
      DEFAULT_DETECTION_CONFIG,
    );
    expect(input).toEqual([later, earlier]);
  });

  it('las reglas usan los umbrales de la configuración', () => {
    const lateNight: DetectionConfig = {
      ...DEFAULT_DETECTION_CONFIG,
      unusualHours: { fromHourUtc: 22, toHourUtc: 23 },
    };
    const engine = new DetectionEngine([exampleRule], lateNight);

    const alerts = engine.analyze([
      event({ eventId: 'evt-3am', timestamp: '2026-12-10T03:00:00Z' }),
      event({ eventId: 'evt-11pm', timestamp: '2026-12-10T23:00:00Z' }),
    ]);

    expect(alerts.map((a) => a.eventId)).toEqual(['evt-11pm']);
  });
});

describe('DetectionModule', () => {
  it('expone el motor listo para usar desde otros módulos', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [DetectionModule],
    }).compile();

    const engine = moduleRef.get(DetectionEngine);

    expect(engine.analyze([event()])).toEqual([]);
  });
});
