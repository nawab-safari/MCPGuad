module.exports = async ({github, context, body}) => {
  const drift = body.slice(0, 6000);
  const commentBody = `### MCPGuard drift check\n\n\`\`\`\n${drift}\n\`\`\`\n\n> Posted by \`.github/workflows/mcpguard.yml\` — review \`mcp.lock\` diff before merging.`;
  const issue_number = context.issue.number;
  if (!issue_number) { console.log('no issue number, skip comment'); return; }
  const { data: comments } = await github.rest.issues.listComments({ owner: context.repo.owner, repo: context.repo.repo, issue_number });
  const mine = comments.find(c => c.body.includes('MCPGuard drift check'));
  if (mine) {
    await github.rest.issues.updateComment({ owner: context.repo.owner, repo: context.repo.repo, comment_id: mine.id, body: commentBody });
  } else {
    await github.rest.issues.createComment({ owner: context.repo.owner, repo: context.repo.repo, issue_number, body: commentBody });
  }
};
