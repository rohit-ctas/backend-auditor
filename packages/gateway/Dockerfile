FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json* ./
COPY packages ./packages
RUN npm ci --omit=dev && npm run build
EXPOSE 8787
ENV NODE_ENV=production
CMD ["node", "packages/gateway/dist/server.js", "serve"]
