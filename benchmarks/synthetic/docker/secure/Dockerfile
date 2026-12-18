FROM node:20.19.0-alpine
RUN addgroup -S app && adduser -S app -G app
WORKDIR /app
COPY --chown=app:app . /app
USER app
HEALTHCHECK CMD node --version || exit 1
CMD ["node", "server.js"]
