//! Provider-specific rendering for test posts, issue creation and rollout results.
use serde_json::{Value, json};
#[derive(Clone, Copy)]
pub(super) enum Level {
    Info,
    Success,
    Failure,
}

pub(super) struct Event<'a> {
    pub title: &'a str,
    pub title_zh: &'a str,
    pub summary: &'a str,
    pub subject: &'a str,
    pub level: Level,
    pub environment: &'a str,
    pub description: &'a str,
    pub creator: &'a str,
    pub creator_email: &'a str,
    pub link: &'a str,
    pub actor: &'a str,
    pub email: &'a str,
    pub project: &'a str,
    pub project_title: &'a str,
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
fn html(text: &str) -> String {
    escape(text).replace('"', "&quot;").replace('\'', "&#39;")
}

impl Event<'_> {
    pub fn render(&self, kind: &str, adaptive: bool) -> Value {
        let title = self.title;
        let summary = self.summary;
        let subject = self.subject;
        let environment = self.environment;
        let (emoji, color, discord, wecom) = match self.level {
            Level::Info => ("", "#1264A3", "", ""),
            Level::Success => (
                "✅ ",
                "#2EB67D",
                ":white_check_mark: ",
                r#"<font color="green">Success</font> "#,
            ),
            Level::Failure => (
                "❗ ",
                "#E01E5A",
                ":exclamation: ",
                r#"<font color="red">Error</font> "#,
            ),
        };
        let description = self.description;
        let creator = format!("{} ({})", self.creator, self.creator_email);
        let link = self.link;
        let actor = if self.actor.is_empty() {
            String::new()
        } else {
            format!("{} ({})", self.actor, self.email)
        };
        let project = self.project_title;
        let id = self.project;
        let mut fields = vec![("Project Title", project), ("Project ID", id)];
        if matches!(self.level, Level::Info) {
            fields.extend([
                ("Issue", subject),
                ("Issue Creator", creator.as_str()),
                ("Issue Description", description),
            ]);
        } else {
            if !subject.is_empty() {
                fields.push(("Rollout", subject));
            }
            if !environment.is_empty() {
                fields.push(("Environment", environment));
            }
        }
        let facts = || {
            fields
                .iter()
                .map(|(k, v)| json!({"name":k,"value":v}))
                .collect::<Vec<_>>()
        };
        match kind {
            "SLACK" => {
                let section =
                    |text: &str| json!({"type":"section","text":{"type":"mrkdwn","text":text}});
                let mut info = format!("*Project:* {}", escape(project));
                if !self.creator.is_empty() {
                    info.push_str(&format!("  |  *Creator:* {}", escape(self.creator)));
                }
                if !environment.is_empty() {
                    info.push_str(&format!("  |  *Env:* {}", escape(environment)));
                }
                if !self.actor.is_empty() {
                    info.push_str(&format!("  |  *By:* {}", escape(self.actor)));
                }
                let mut blocks = vec![
                    section(&format!("{emoji}*<{link}|{}>*", escape(title))),
                    section(&escape(summary)),
                ];
                if !subject.is_empty() {
                    blocks.push(section(&format!("*{}*", escape(subject))));
                }
                if !description.is_empty() {
                    blocks.push(section(&escape(description)));
                }
                blocks.push(json!({"type":"context","elements":[{"type":"mrkdwn","text":info}]}));
                blocks.push(json!({"type":"actions","elements":[{"type":"button","text":{"type":"plain_text","text":"View in Bytebase"},"url":link}]}));
                json!({"attachments":[{"color":color,"blocks":blocks}]})
            }
            "DISCORD" => {
                let mut embed = json!({"title":format!("{discord}{title}"),"type":"rich","description":summary,"url":link,"timestamp":"","fields":facts()});
                if !actor.is_empty() {
                    embed["author"] = json!({"name":actor});
                }
                json!({"embeds":[embed]})
            }
            "TEAMS" if adaptive => {
                let mut rows = fields
                    .iter()
                    .map(|(k, v)| json!({"title":k,"value":v}))
                    .collect::<Vec<_>>();
                if !actor.is_empty() {
                    rows.push(json!({"title":"Actor","value":actor}));
                }
                json!({"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{"type":"AdaptiveCard","version":"1.4","body":[
 {"type":"TextBlock","text":title,"size":"Large","weight":"Bolder","wrap":true},
 {"type":"TextBlock","text":summary,"wrap":true},
 {"type":"FactSet","facts":rows}],"actions":[{"type":"Action.OpenUrl","title":"View in Bytebase","url":link}]}}]})
            }
            "TEAMS" => {
                json!({"@type":"MessageCard","@context":"https://schema.org/extensions","summary":title,"themeColor":"4f46e5","title":title,
 "sections":[{"activityTitle":actor,"activitySubtitle":"","facts":facts(),"text":summary}],
 "potentialAction":[{"@type":"OpenUri","name":"View in Bytebase","targets":[{"os":"default","uri":link}]}]})
            }
            "GOOGLE_CHAT" => {
                let paragraph = |s: &str| json!({"textParagraph":{"text":s}});
                let mut meta = vec![];
                if !project.is_empty() {
                    meta.push(format!("<b>Project:</b> {}", html(project)))
                }
                if !self.creator.is_empty() {
                    meta.push(format!("<b>Creator:</b> {}", html(self.creator)));
                }
                if !environment.is_empty() {
                    meta.push(format!("<b>Environment:</b> {}", html(environment)));
                }
                if !self.actor.is_empty() {
                    meta.push(format!("<b>By:</b> {}", html(self.actor)));
                }
                let mut widgets = vec![paragraph(&html(summary))];
                for text in [subject, description] {
                    if !text.is_empty() {
                        widgets.push(paragraph(&format!("<b>{}</b>", html(text))));
                    }
                }
                if !meta.is_empty() {
                    widgets.push(paragraph(&meta.join("<br>")))
                }
                widgets.push(json!({"buttonList":{"buttons":[{"text":"View in Bytebase","onClick":{"openLink":{"url":link}}}]}}));
                json!({"cardsV2":[{"card":{"header":{"title":format!("{emoji}{}",html(title)),"subtitle":html(project)},"sections":[{"widgets":widgets}]}}]})
            }
            "DINGTALK" => {
                let zh = self.title_zh;
                let mut text = format!("# {zh}\n> {summary}");
                for (name, value) in fields {
                    let zh_name = match name {
                        "Project Title" => "项目名称",
                        "Project ID" => "项目 ID",
                        "Issue" => "工单",
                        "Issue Creator" => "工单创建者",
                        "Issue Description" => "工单描述",
                        "Rollout" => "发布",
                        "Environment" => "环境",
                        _ => name,
                    };
                    text.push_str(&format!("\n##### **{zh_name}:** {value}"));
                }
                if !actor.is_empty() {
                    text.push_str(&format!("\n##### **由:** {actor}"));
                }
                text.push_str(&format!("\n##### [在 Bytebase 中显示]({link})"));
                json!({"msgtype":"markdown","markdown":{"title":zh,"text":text},"at":{"atMobiles":null}})
            }
            "WECOM" | "LARK" | "FEISHU" => {
                let mut text = fields
                    .iter()
                    .map(|(k, v)| format!("**{k}**: {v}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                if !actor.is_empty() {
                    text.push_str(&format!("\n**Actor**: {actor}"));
                }
                text.push_str(&format!("\n[View in Bytebase]({link})"));
                if kind == "WECOM" {
                    json!({"msgtype":"markdown","markdown":{"content":format!("# {wecom}{title}\n> {summary}\n\n{text}")}})
                } else {
                    json!({"msg_type":"interactive","card":{"config":{"wide_screen_mode":true,"enable_forward":true},"header":{"title":{"content":title,"tag":"plain_text"}},"i18n_elements":{"en_us":[{"tag":"markdown","content":format!("{summary}\n{text}")}]}}})
                }
            }
            _ => unreachable!("validated webhook kind"),
        }
    }
}
