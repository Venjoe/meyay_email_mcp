# Releasing

The repository must be public first: the README on npm links to it.

1. On a branch, set the version in `package.json`, `package-lock.json` (`npm version <version> --no-git-tag-version` does both) and `src/mcp/server.ts`. For the first release on npm, also change the installation in `README.md` and `README.zh-CN.md` back to `npm install -g meyay-email-mcp` and remove the note there; merge that right after publishing.
2. Run the CI workflow by hand (**Actions → CI → Run workflow**) and merge when it passes.
3. From a clean checkout of `main`, publish the npm package. Look at the file list first:
   ```bash
   npm ci
   npm pack --dry-run
   npm publish
   ```
4. Publish the Docker image for x64 and ARM64. The build needs no emulator:
   ```bash
   docker login ghcr.io
   docker buildx build --platform linux/amd64,linux/arm64 --push \
     -t ghcr.io/venjoe/meyay-email-mcp:<version> -t ghcr.io/venjoe/meyay-email-mcp:latest .
   ```
   If Docker says that the driver does not support multi-platform builds, run `docker buildx create --use` once. GitHub creates the image as private: make it public in the package's settings.
5. Tag the commit: `git tag v<version> && git push origin v<version>`.
