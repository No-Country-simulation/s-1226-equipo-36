import type { DetectionConfig } from '../detection.config.js';
import type { DetectionRule, RuleMatch } from './detection-rule.js';

interface FailureTracker {
  recentFailures: number[];
  isUnderAttack: boolean;
}

function startsAttack(
  trackers: Map<string, FailureTracker>,
  key: string,
  time: number,
  { minFailedAttempts, windowSeconds }: DetectionConfig['bruteForce'],
): boolean {
  const previous = trackers.get(key);

  const recentFailures = (previous?.recentFailures ?? []).filter(
    (failure) => time - failure <= windowSeconds * 1000,
  );
  recentFailures.push(time);

  const isUnderAttack = recentFailures.length >= minFailedAttempts;
  trackers.set(key, { recentFailures, isUnderAttack });

  return isUnderAttack && !previous?.isUnderAttack;
}

export const bruteForceRule: DetectionRule = {
  id: 'BRUTE_FORCE',
  name: 'Fuerza bruta',

  evaluate: (events, config) => {
    const failuresByUser = new Map<string, FailureTracker>();
    const failuresByIp = new Map<string, FailureTracker>();
    const matches: RuleMatch[] = [];

    for (const event of events) {
      if (event.action !== 'LOGIN' || event.status !== 'FAILED') continue;

      const time = Date.parse(event.timestamp);
      const userAttacked = startsAttack(
        failuresByUser,
        event.userId,
        time,
        config.bruteForce,
      );
      const ipAttacking = startsAttack(
        failuresByIp,
        event.sourceIp,
        time,
        config.bruteForce,
      );

      if (userAttacked || ipAttacking) {
        matches.push({
          event,
          severity: 'HIGH',
          message:
            'Posible ataque de fuerza bruta detectado: 5 o más intentos de inicio de sesión fallidos en menos de 5 minutos.',
        });
      }
    }

    return matches;
  },
};
