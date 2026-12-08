import { Module } from '@nestjs/common';
import { UsersController } from './users.controller';
import { AdminController } from './admin.controller';

@Module({
  controllers: [UsersController, AdminController],
})
export class AppModule {}
