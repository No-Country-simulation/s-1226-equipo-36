export type EventAction = 'LOGIN' | 'READ' | 'WRITE' | 'DELETE';

export type EventStatus = 'SUCCESS' | 'FAILED';

export interface AccessEvent {
  eventId: string;
  userId: string;

  timestamp: string;
  sourceIp: string;
  location: string;
  resource: string;
  action: EventAction;
  status: EventStatus;
}
