/**
 * The API's Lambda adapter, separate from the entry point so tests can drive it with real
 * API Gateway HTTP API (payload 2.0) events. Base64 request bodies are decoded to the exact
 * bytes before Fastify sees them, so the webhook HMAC is checked over the raw body.
 */
import awsLambdaFastify from '@fastify/aws-lambda';
import type { FastifyInstance } from 'fastify';

export function lambdaHandler(app: FastifyInstance) {
  return awsLambdaFastify(app, {
    decorateRequest: false,
    // Keep `?path=/a,b` a string: our query schemas expect single values.
    parseCommaSeparatedQueryParams: false,
  });
}
