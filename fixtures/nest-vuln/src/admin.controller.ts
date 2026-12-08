import { Controller, Delete, Get, Param } from '@nestjs/common';

const dynamicAdminPath = process.env.ADMIN_DYNAMIC_ROUTE || 'metrics';

// Seeded vulnerability: missing @UseGuards(JwtAuthGuard) on AdminController
@Controller('admin')
export class AdminController {
  @Delete('users/:id')
  async deleteUser(@Param('id') id: string) {
    return this.prisma.user.delete({ where: { id } });
  }

  @Get(dynamicAdminPath)
  getMetrics() {
    return { ok: true };
  }
}
