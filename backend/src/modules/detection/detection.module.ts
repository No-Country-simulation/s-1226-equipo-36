import { Module } from '@nestjs/common';
import { DetectionEngine } from './detection-engine.js';
import {
  DEFAULT_DETECTION_CONFIG,
  DETECTION_CONFIG,
} from './detection.config.js';
import { DETECTION_RULES } from './rules/detection-rule.js';
import type { DetectionRule } from './rules/detection-rule.js';
import { impossibleTravelRule } from './rules/impossible-travel.rule.js';


const rules: DetectionRule[] = [impossibleTravelRule];

@Module({
  providers: [
    { provide: DETECTION_RULES, useValue: rules },
    { provide: DETECTION_CONFIG, useValue: DEFAULT_DETECTION_CONFIG },
    DetectionEngine,
  ],
  exports: [DetectionEngine],
})
export class DetectionModule {}
