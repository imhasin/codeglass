import { Controller, Get, Query, Param } from '@nestjs/common';
import { execSync } from 'child_process';
import * as crypto from 'crypto';

@Controller('tools')
export class ToolsController {
  @Get('dig/:host')
  dig(@Param('host') host: string): string {
    return execSync(`dig ${host}`).toString();
  }

  @Get('hash')
  hash(@Query('v') v: string): string {
    return crypto.createHash('md5').update(v).digest('hex');
  }

  token(): string {
    return Math.random().toString(36).slice(2);
  }
}
