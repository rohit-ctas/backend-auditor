import { Controller, Get, Patch, Param, Body, Req, UseGuards } from '@nestjs/common';
import { JwtAuthGuard, Public } from './auth.guard';

@Controller('users')
@UseGuards(JwtAuthGuard)
export class UsersController {
  @Public()
  @Get('public/directory')
  listDirectory() {
    return { users: [] };
  }

  // Protected by JwtAuthGuard, BOLA/IDOR indicator (reads :id without req.user.id check)
  @Get(':id')
  async findOne(@Param('id') id: string) {
    return this.prisma.user.findUnique({ where: { id } });
  }

  @Patch(':id')
  async update(@Param('id') id: string, @Body() body: Record<string, unknown>, @Req() req: { user: { id: string } }) {
    if (req.user.id !== id) {
      throw new Error('Forbidden');
    }
    return this.prisma.user.update({ where: { id }, data: body });
  }
}
