FROM node:22-alpine
WORKDIR /app
COPY server.js lamha.html package.json ./
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8765
EXPOSE 8765
CMD ["node", "server.js"]
