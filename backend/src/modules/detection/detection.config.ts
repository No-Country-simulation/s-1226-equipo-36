export interface DetectionConfig {
  bruteForce: {
    minFailedAttempts: number;
    windowSeconds: number;
  };
  impossibleTravel: {
    windowSeconds: number;
  };
  unusualHours: {
    fromHourUtc: number;
    toHourUtc: number;
  };
  anomalousCredentials: {

    minDistinctIps: number;
    windowSeconds: number;
    criticalResource: string;
  };
}

export const DEFAULT_DETECTION_CONFIG: DetectionConfig = {
  bruteForce: { minFailedAttempts: 5, windowSeconds: 300 },
  impossibleTravel: { windowSeconds: 7200 },
  unusualHours: { fromHourUtc: 0, toHourUtc: 5 },
  anomalousCredentials: {
    minDistinctIps: 3,
    windowSeconds: 24 * 60 * 60,
    criticalResource: 'admin-panel',
  },
};


export const DETECTION_CONFIG = Symbol('DETECTION_CONFIG');
