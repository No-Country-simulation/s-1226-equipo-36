import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import type { AccessEvent } from './domain/access-event.js';
import type { Alert } from './domain/alert.js';
import { DETECTION_CONFIG } from './detection.config.js';
import type { DetectionConfig } from './detection.config.js';
import { DETECTION_RULES } from './rules/detection-rule.js';
import type { DetectionRule, RuleMatch } from './rules/detection-rule.js';


@Injectable()
export class DetectionEngine {
  constructor(
    @Inject(DETECTION_RULES) private readonly rules: readonly DetectionRule[],
    @Inject(DETECTION_CONFIG) private readonly config: DetectionConfig,
  ) {}

  analyze(events: readonly AccessEvent[]): Alert[] {

    const ordered = [...events].sort(
      (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
    );

    return this.rules.flatMap((rule) =>
      rule
        .evaluate(ordered, this.config)
        .map((match) => this.toAlert(rule, match)),
    );
  }

  private toAlert(rule: DetectionRule, match: RuleMatch): Alert {
    return {
      alertId: randomUUID(),
      eventId: match.event.eventId,
      userId: match.event.userId,
      scenario: rule.id,
      severity: match.severity,
      message: match.message,
      timestamp: match.event.timestamp,
    };
  }
}
