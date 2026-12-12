//! Provider-specific rendering of the ProjectService test event.
use serde_json::{Value, json};
pub(super) struct Event<'a> {
    pub title: &'a str,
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
        let title = format!("Test webhook {:?}", self.title);
        let link = self.link;
        let actor = format!("{} ({})", self.actor, self.email);
        let project = self.project_title;
        let id = self.project;
        let fields = [
            ("Project Title", project),
            ("Project ID", id),
            ("Issue", "Test issue"),
            ("Issue Creator", &actor),
            ("Issue Description", "This is a test issue"),
        ];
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
                if !self.actor.is_empty() {
                    let name = escape(self.actor);
                    info.push_str(&format!("  |  *Creator:* {name}  |  *By:* {name}"))
                }
                json!({"attachments":[{"color":"#1264A3","blocks":[
 section(&format!("*<{link}|{}>*",escape(&title))),section("This is a test"),section("*Test issue*"),section("This is a test issue"),
 {"type":"context","elements":[{"type":"mrkdwn","text":info}]},
 {"type":"actions","elements":[{"type":"button","text":{"type":"plain_text","text":"View in Bytebase"},"url":link}]}]}]})
            }
            "DISCORD" => {
                json!({"embeds":[{"title":title,"type":"rich","description":"This is a test","url":link,"timestamp":"","author":{"name":actor},"fields":facts()}]})
            }
            "TEAMS" if adaptive => {
                let mut rows = fields
                    .iter()
                    .map(|(k, v)| json!({"title":k,"value":v}))
                    .collect::<Vec<_>>();
                rows.push(json!({"title":"Actor","value":actor}));
                json!({"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{"type":"AdaptiveCard","version":"1.4","body":[
 {"type":"TextBlock","text":title,"size":"Large","weight":"Bolder","wrap":true},
 {"type":"TextBlock","text":"This is a test","wrap":true},
 {"type":"FactSet","facts":rows}],"actions":[{"type":"Action.OpenUrl","title":"View in Bytebase","url":link}]}}]})
            }
            "TEAMS" => {
                json!({"@type":"MessageCard","@context":"https://schema.org/extensions","summary":title,"themeColor":"4f46e5","title":title,
 "sections":[{"activityTitle":actor,"activitySubtitle":"","facts":facts(),"text":"This is a test"}],
 "potentialAction":[{"@type":"OpenUri","name":"View in Bytebase","targets":[{"os":"default","uri":link}]}]})
            }
            "GOOGLE_CHAT" => {
                let paragraph = |s: &str| json!({"textParagraph":{"text":s}});
                let mut meta = vec![];
                if !project.is_empty() {
                    meta.push(format!("<b>Project:</b> {}", html(project)))
                }
                if !self.actor.is_empty() {
                    let name = html(self.actor);
                    meta.push(format!("<b>Creator:</b> {name}"));
                    meta.push(format!("<b>By:</b> {name}"))
                }
                let mut widgets = vec![
                    paragraph("This is a test"),
                    paragraph("<b>Test issue</b>"),
                    paragraph("<b>This is a test issue</b>"),
                ];
                if !meta.is_empty() {
                    widgets.push(paragraph(&meta.join("<br>")))
                }
                widgets.push(json!({"buttonList":{"buttons":[{"text":"View in Bytebase","onClick":{"openLink":{"url":link}}}]}}));
                json!({"cardsV2":[{"card":{"header":{"title":html(&title),"subtitle":html(project)},"sections":[{"widgets":widgets}]}}]})
            }
            "DINGTALK" => {
                let zh = format!("测试 webhook {:?}", self.title);
                let text = format!(
                    "# {zh}\n> This is a test\n##### **项目名称:** {project}\n##### **项目 ID:** {id}\n##### **工单:** Test issue\n##### **工单创建者:** {actor}\n##### **工单描述:** This is a test issue\n##### **由:** {actor}\n##### [在 Bytebase 中显示]({link})"
                );
                json!({"msgtype":"markdown","markdown":{"title":zh,"text":text},"at":{"atMobiles":null}})
            }
            "WECOM" | "LARK" | "FEISHU" => {
                let mut text = fields
                    .iter()
                    .map(|(k, v)| format!("**{k}**: {v}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                text.push_str(&format!("\n**Actor**: {actor}\n[View in Bytebase]({link})"));
                if kind == "WECOM" {
                    json!({"msgtype":"markdown","markdown":{"content":format!("# {title}\n> This is a test\n\n{text}")}})
                } else {
                    json!({"msg_type":"interactive","card":{"config":{"wide_screen_mode":true,"enable_forward":true},"header":{"title":{"content":title,"tag":"plain_text"}},"i18n_elements":{"en_us":[{"tag":"markdown","content":format!("This is a test\n{text}")}]}}})
                }
            }
            _ => unreachable!("validated webhook kind"),
        }
    }
}
