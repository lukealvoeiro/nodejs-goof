FROM node:22-alpine3.25 AS dependencies
WORKDIR /usr/src/goof
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts

FROM alpine:3.25
RUN apk upgrade --no-cache && apk add --no-cache libstdc++ ca-certificates \
    && adduser -D goof
COPY --from=dependencies /usr/local/bin/node /usr/local/bin/node
COPY --from=dependencies /usr/src/goof/node_modules /usr/src/goof/node_modules
WORKDIR /usr/src/goof
ENV NODE_ENV=production
COPY app.js import-file.js mongoose-db.js mysql-db.js passwords.js ./
COPY routes ./routes
COPY views ./views
COPY public ./public

USER goof
EXPOSE 3001
CMD ["node", "app.js"]
