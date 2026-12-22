import type { AccessEvent } from '../domain/access-event.js';
import type { DetectionRule, RuleMatch } from './detection-rule.js';

export const impossibleTravelRule: DetectionRule = {
  id: 'IMPOSSIBLE_TRAVEL',
  name: 'Viaje imposible',

  evaluate: (events, config) => {
    const windowMs = config.impossibleTravel.windowSeconds * 1000;
    const lastSuccessByUser = new Map<string, AccessEvent>();
    const matches: RuleMatch[] = [];

    for (const event of events) {
      if (event.status !== 'SUCCESS') continue;

      const previous = lastSuccessByUser.get(event.userId);
      lastSuccessByUser.set(event.userId, event);

      if (!previous || previous.location === event.location) continue;

      const elapsedMs =
        Date.parse(event.timestamp) - Date.parse(previous.timestamp);

      if (elapsedMs < windowMs) {
        matches.push({
          event,
          severity: 'HIGH',
          message:
            'Acceso geográfico inusual: autenticación exitosa desde ubicaciones distintas en un intervalo de tiempo imposible.',
        });
      }
    }

    return matches;
  },
};
