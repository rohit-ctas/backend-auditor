import Fastify from 'fastify';
import { authenticate } from './hooks/auth.js';
import ordersPlugin from './plugins/orders.js';

const fastify = Fastify();

fastify.get('/health', async () => ({ ok: true }));

fastify.register(ordersPlugin, { prefix: '/api/orders' });

// Route with explicit preHandler
fastify.post(
  '/api/payments',
  { preHandler: [authenticate] },
  async (request) => {
    return { paidBy: request.user.id };
  },
);

// Unprotected admin route via fastify.route()
fastify.route({
  method: 'DELETE',
  url: '/api/admin/purge',
  handler: async () => {
    await OrderModel.deleteMany({});
    return { purged: true };
  },
});

const dynUrl = process.env.DYNAMIC_URL || '/api/dynamic';
fastify.get(dynUrl, async () => ({ dynamic: true }));

export default fastify;
