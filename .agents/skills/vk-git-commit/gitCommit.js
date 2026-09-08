#!/usr/bin/env node

/**
 * gitCommit.js - Git 提交并推送脚本
 *
 * 自动执行: git pull → git add → git commit → git push
 *
 * Usage:
 *   node gitCommit.js --title "提交标题" --body "提交正文" [--local] [--skipPull] [--projectPath "路径"] [--paths "路径1,路径2"] [--staged] [--pushOnly]
 */

const { execSync } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');

// ==================== 参数解析 ====================

function parseArgs(args) {
  const result = {
    projectPath: null,
    title: null,
    body: null,
    local: false,
    skipPull: false,
    pushOnly: false,
    staged: false,
    paths: [],
  };

  const getArgValue = (key) => {
    const index = args.indexOf(key);
    if (index !== -1 && args[index + 1] && !args[index + 1].startsWith('--')) {
      return args[index + 1];
    }
    return null;
  };

  result.projectPath = getArgValue('--projectPath') || path.resolve(__dirname, '../../..');
  result.title = getArgValue('--title');
  result.body = getArgValue('--body');
  result.local = args.includes('--local');
  result.skipPull = args.includes('--skipPull');
  result.pushOnly = args.includes('--pushOnly');
  result.staged = args.includes('--staged');

  const pathArgs = [];
  for (let index = 0; index < args.length; index++) {
    if (args[index] === '--paths' && args[index + 1] && !args[index + 1].startsWith('--')) {
      pathArgs.push(args[index + 1]);
    }
  }
  result.paths = pathArgs
    .flatMap((value) => value.split(','))
    .map((value) => value.trim())
    .filter(Boolean);

  return result;
}

function printUsage() {
  console.log(`
gitCommit.js - Git 提交并推送脚本

自动执行流程: git pull → git add → git commit → git push

Usage:
  node gitCommit.js --title "提交标题" --body "提交正文" [--local] [--skipPull] [--projectPath "项目路径"] [--paths "路径1,路径2"] [--staged] [--pushOnly]

Arguments:
  --title         提交标题（必填），如 "feat: 新增用户管理页面"
  --body          提交正文（选填），多行内容用双引号包裹，换行用 \\n 表示
  --local         仅提交到本地，不推送到远程（选填，默认会推送）
  --skipPull      跳过 git pull，适合分批提交时的后续批次
  --pushOnly      仅推送当前分支，不执行 pull / add / commit
  --projectPath   项目根目录的绝对路径（选填，默认从脚本位置自动推导）
  --paths         仅暂存并提交指定路径，多个路径用逗号分隔；可重复传入多次
  --staged        直接提交当前已暂存内容，跳过 git add

Examples:
  node gitCommit.js --title "feat: 新增用户管理页面" --body "- 新增列表页面\\n- 新增搜索功能"
  node gitCommit.js --title "fix: 修复登录bug" --local
  node gitCommit.js --title "refactor: 拆分表格与表单改动" --paths "src/pages/user,src/components/user-form.vue"
  node gitCommit.js --title "fix: 修复边界校验" --staged
  node gitCommit.js --title "feat: 第二批本地提交" --local --skipPull --paths "src/pages/order"
  node gitCommit.js --pushOnly
`);
}

function quotePathSpec(value) {
  return `"${value.replace(/(["\\])/g, '\\$1')}"`;
}

function buildAddCommand(paths) {
  if (!paths || paths.length === 0) {
    return 'git add -A';
  }

  const pathSpec = paths.map(quotePathSpec).join(' ');
  return `git add -A -- ${pathSpec}`;
}

// ==================== Git 操作 ====================

function runGit(command, projectPath) {
  try {
    const result = execSync(command, {
      cwd: projectPath,
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return { success: true, output: result.trim() };
  } catch (err) {
    return { success: false, output: err.stderr ? err.stderr.trim() : err.message };
  }
}

function pushCurrentBranch(projectPath) {
  console.log('正在推送到远程...');
  const branchResult = runGit('git rev-parse --abbrev-ref HEAD', projectPath);
  const branchName = branchResult.success ? branchResult.output : 'HEAD';
  const pushResult = runGit(`git push origin ${branchName}`, projectPath);
  if (!pushResult.success) {
    return { success: false, message: `推送失败: ${pushResult.output}` };
  }
  console.log(`推送成功: ${pushResult.output || '已完成'}`);
  return { success: true, message: `推送成功: ${branchName}` };
}

/**
 * 执行完整的 git 提交流程
 * @param {object} options - 参数
 * @param {string} options.projectPath - 项目根目录绝对路径
 * @param {string} options.title - 提交标题
 * @param {string} options.body - 提交正文（可选）
 * @param {boolean} options.local - 是否仅本地提交
 * @param {boolean} options.skipPull - 是否跳过 git pull
 * @param {boolean} options.pushOnly - 是否仅推送当前分支
 * @param {boolean} options.staged - 是否直接提交当前已暂存内容
 * @param {string[]} options.paths - 仅暂存并提交的路径列表
 * @returns {{success: boolean, message: string}}
 */
function gitCommit({ projectPath, title, body, local, skipPull, pushOnly, staged, paths }) {
  if (pushOnly) {
    return pushCurrentBranch(projectPath);
  }

  // 步骤 1: git pull
  if (skipPull) {
    console.log('检测到 --skipPull，跳过拉取远程更新');
  } else {
    console.log('正在拉取远程更新...');
    const pullResult = runGit('git pull', projectPath);
    if (!pullResult.success) {
      // pull 失败不终止，可能有本地未提交的变更导致冲突
      // 但提示用户注意
      console.log(`拉取提醒: ${pullResult.output}`);
    } else if (pullResult.output) {
      console.log(`拉取结果: ${pullResult.output}`);
    }
  }

  // 步骤 2: git add -A / git add -A -- <paths>
  if (staged) {
    console.log('检测到 --staged，跳过暂存，直接提交当前已暂存内容...');
  } else {
    const addCommand = buildAddCommand(paths);
    const stagingScope = paths && paths.length > 0 ? `指定路径: ${paths.join(', ')}` : '所有变更';
    console.log(`正在暂存${stagingScope}...`);
    const addResult = runGit(addCommand, projectPath);
    if (!addResult.success) {
      return { success: false, message: `暂存失败: ${addResult.output}` };
    }
    console.log('暂存完成');
  }

  // 步骤 3: 构建 commit message
  // 正文中的 \n 转换为真实换行
  let commitMessage = title;
  if (body) {
    commitMessage += '\n\n' + body.replace(/\\n/g, '\n');
  }
  commitMessage += '\n\nCo-Authored-By: skill vk-git-commit';

  // 步骤 4: git commit（通过临时文件传递消息，避免 shell 换行符截断）
  console.log(`正在提交: ${title}`);
  const tmpFile = path.join(os.tmpdir(), `git-commit-msg-${Date.now()}.txt`);
  let commitResult;
  try {
    fs.writeFileSync(tmpFile, commitMessage, 'utf-8');
    commitResult = runGit(`git commit -F "${tmpFile}"`, projectPath);
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch (e) {
      /* ignore */
    }
  }
  if (!commitResult.success) {
    // 可能没有变更需要提交
    if (commitResult.output.includes('nothing to commit')) {
      return { success: true, message: '没有变更需要提交' };
    }
    return { success: false, message: `提交失败: ${commitResult.output}` };
  }
  console.log(`提交成功: ${commitResult.output}`);

  // 步骤 5: git push（除非 --local）
  if (local) {
    console.log('仅本地提交，不推送到远程');
    return { success: true, message: `本地提交成功: ${title}` };
  }

  const pushResult = pushCurrentBranch(projectPath);
  if (!pushResult.success) {
    return pushResult;
  }

  return { success: true, message: `提交并推送成功: ${title}` };
}

// ==================== 主函数 ====================

function main() {
  const args = process.argv.slice(2);

  if (args.includes('--help') || args.includes('-h') || args.length === 0) {
    printUsage();
    process.exit(0);
  }

  const params = parseArgs(args);

  // 参数校验
  if (!params.pushOnly && !params.title) {
    console.error('错误: 缺少 --title 参数');
    printUsage();
    process.exit(1);
  }

  if (params.staged && params.paths.length > 0) {
    console.error('错误: --staged 与 --paths 不能同时使用');
    printUsage();
    process.exit(1);
  }

  if (params.pushOnly && (params.title || params.body || params.local || params.skipPull || params.staged || params.paths.length > 0)) {
    console.error('错误: --pushOnly 仅用于推送当前分支，不能与 --title、--body、--local、--skipPull、--paths、--staged 同时使用');
    printUsage();
    process.exit(1);
  }

  const result = gitCommit(params);

  if (result.success) {
    console.log(result.message);
  } else {
    console.error(result.message);
    process.exit(1);
  }
}

// 导出函数供外部使用
module.exports = {
  gitCommit,
};

// 如果直接运行此脚本
if (require.main === module) {
  main();
}
