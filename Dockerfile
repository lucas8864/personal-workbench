FROM node:24-alpine
WORKDIR /app
COPY server.js ./
COPY public ./public
RUN mkdir -p /data
ENV DB_PATH=/data/workbench.db
ENV PORT=3000
EXPOSE 3000
CMD ["node", "server.js"]
