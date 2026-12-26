import fs from 'node:fs';

/**
 * Reads settings from ENV_FILE_PATH, or .env in the working directory. Variables that are already
 * set win. In the container Docker Compose has passed them in, and a mounted .env is only written to.
 */
export function loadEnvFile(): void {
  if (process.env.DOCKER_CONTAINER === 'true') return;
  const file = process.env.ENV_FILE_PATH?.trim() || './.env';
  if (fs.existsSync(file)) process.loadEnvFile(file);
}
