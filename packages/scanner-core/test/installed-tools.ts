import { repositoryTools, type RepositoryToolRunner } from "../src/index.js";

/** Answers version probes with the expected versions and forwards real runs. */
export function withInstalledTools(
  runner: RepositoryToolRunner
): RepositoryToolRunner {
  return {
    async run(command, args, options) {
      const tool = Object.values(repositoryTools).find(
        (candidate) => candidate.command === command
      );
      return tool && args.join(" ") === tool.versionArgs.join(" ")
        ? { exitCode: 0, stdout: `${tool.expectedVersion}\n`, stderr: "" }
        : runner.run(command, args, options);
    }
  };
}
