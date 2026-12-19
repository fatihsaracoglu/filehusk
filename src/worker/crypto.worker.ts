/// <reference lib="webworker" />
import { serve } from './handler';
import type { PortLike } from './protocol';

serve(self as unknown as PortLike);
