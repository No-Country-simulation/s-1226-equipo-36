import { Module } from '@nestjs/common';
import { AppController } from './app.controller.js';
import { AppService } from './app.service.js';
import { EventsModule } from './modules/events/events.module.js';
import { DetectionModule } from './modules/detection/detection.module.js';
import { AlertsModule } from './modules/alerts/alerts.module.js';
import { AnalyticsModule } from './modules/analytics/analytics.module.js';
import { PrismaModule } from './database/prisma/prisma.module.js';

@Module({
  controllers: [AppController],
  providers: [AppService],
  imports: [
    PrismaModule,
    EventsModule,
    DetectionModule,
    AlertsModule,
    AnalyticsModule,
  ],
})
export class AppModule {}
