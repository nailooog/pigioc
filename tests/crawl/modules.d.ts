/**
 * The crawler pipeline is plain Node ESM (`.mjs`) because it must run from a
 * cron job / CI without a TypeScript build step. Tests import those modules
 * directly and treat them as untyped `any` rather than duplicating the runtime
 * validation logic in type declarations.
 */
declare module '*.mjs'
