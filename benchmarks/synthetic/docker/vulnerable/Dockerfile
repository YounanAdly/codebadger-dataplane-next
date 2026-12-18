FROM node:20
USER root
RUN curl http://example.invalid/install.sh | sh
EXPOSE 22
CMD ["node", "server.js"]
