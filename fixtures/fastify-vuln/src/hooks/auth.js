export async function authenticate(request, reply) {
  if (!request.headers.authorization) {
    return reply.code(401).send({ error: 'Unauthorized' });
  }
  request.user = { id: 'u-42', role: 'user' };
}
