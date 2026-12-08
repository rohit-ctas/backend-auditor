import { authenticate } from '../hooks/auth.js';

export default async function ordersPlugin(fastify) {
  // Encapsulated hook: applies only inside ordersPlugin
  fastify.addHook('onRequest', authenticate);

  fastify.get('/', async (request) => {
    return { orders: [], userId: request.user.id };
  });

  // Protected by plugin hook, BOLA/IDOR indicator (reads :id without user check)
  fastify.get('/:id', async (request) => {
    return OrderModel.findById(request.params.id);
  });
}
