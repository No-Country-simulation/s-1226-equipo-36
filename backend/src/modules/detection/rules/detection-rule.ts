import type { AccessEvent } from '../domain/access-event.js';
import type { Scenario, Severity } from '../domain/alert.js';
import type { DetectionConfig } from '../detection.config.js';


export interface RuleMatch {

  event: AccessEvent;
  severity: Severity;
  message: string;
}


export interface DetectionRule {
  readonly id: Scenario;
  readonly name: string;

  evaluate(
    events: readonly AccessEvent[],
    config: DetectionConfig,
  ): RuleMatch[];
}


export const DETECTION_RULES = Symbol('DETECTION_RULES');
