export type ApprovalNotice = {
  grantId: string;
  tenantId: string;
  requester: string;
  managerUpn: string;
  reason: string;
  minutes: number;
  device: string;
  computer: string;
  token: string;
  callbackUrl: string;
};

/** Teams Adaptive Card body. Nothing is sent unless an admin sets a webhook. */
export function teamsCard(notice: ApprovalNotice) {
  return {
    type: "message",
    attachments: [{
      contentType: "application/vnd.microsoft.card.adaptive",
      content: {
        $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
        type: "AdaptiveCard",
        version: "1.4",
        body: [
          { type: "TextBlock", weight: "Bolder", text: "USB access request", wrap: true },
          { type: "TextBlock", text: `${notice.requester} asked for ${notice.minutes} minutes on ${notice.computer}.`, wrap: true },
          { type: "TextBlock", text: notice.device, wrap: true },
          { type: "TextBlock", text: notice.reason, wrap: true },
        ],
        actions: [
          { type: "Action.Http", title: "Approve", method: "POST", url: notice.callbackUrl, body: JSON.stringify({ token: notice.token, action: "approve" }) },
          { type: "Action.Http", title: "Deny", method: "POST", url: notice.callbackUrl, body: JSON.stringify({ token: notice.token, action: "deny" }) },
        ],
      },
    }],
  };
}

/** Slack Block Kit payload. */
export function slackBlocks(notice: ApprovalNotice) {
  return {
    text: `USB access request from ${notice.requester}`,
    blocks: [
      { type: "header", text: { type: "plain_text", text: "USB access request" } },
      { type: "section", text: { type: "mrkdwn", text: `*${notice.requester}* asked for ${notice.minutes} minutes on ${notice.computer}.\n${notice.device}\n${notice.reason}` } },
      {
        type: "actions",
        elements: [
          { type: "button", style: "primary", text: { type: "plain_text", text: "Approve" }, action_id: "approve", value: JSON.stringify({ token: notice.token, action: "approve", grantId: notice.grantId }) },
          { type: "button", style: "danger", text: { type: "plain_text", text: "Deny" }, action_id: "deny", value: JSON.stringify({ token: notice.token, action: "deny", grantId: notice.grantId }) },
        ],
      },
    ],
  };
}
