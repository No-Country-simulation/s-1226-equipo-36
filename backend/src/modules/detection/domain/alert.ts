export type Scenario =
  | 'BRUTE_FORCE'
  | 'IMPOSSIBLE_TRAVEL'
  | 'UNUSUAL_HOURS'
  | 'ANOMALOUS_CREDENTIALS';


export type Severity = 'LOW' | 'MEDIUM' | 'HIGH';

export interface Alert {

  alertId: string;
  eventId: string;
  userId: string;
  scenario: Scenario;
  severity: Severity;
  message: string;
  timestamp: string;
}
