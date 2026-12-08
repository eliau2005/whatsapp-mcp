//! Flatten WhatsApp protobuf messages into what we store and index.

use whatsapp_rust::prelude::*;
use whatsapp_rust::wacore::download::Downloadable;

/// What a message means for storage.
#[derive(Debug, Clone, PartialEq)]
pub enum Extracted {
    /// A regular message to store.
    Message(Content),
    /// Edit of an earlier message (target id, new text).
    Edit { target_id: String, new_text: String },
    /// "Delete for everyone" of an earlier message.
    Revoke { target_id: String },
    /// Reaction to an earlier message (empty emoji = reaction removed). Stored
    /// as an aggregate on the target, not as a message of its own.
    Reaction { target_id: String, emoji: String },
    /// Protocol/housekeeping traffic with nothing to store.
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Content {
    pub kind: &'static str,
    pub text: Option<String>,
    pub quoted_id: Option<String>,
    pub media: Option<MediaMeta>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MediaMeta {
    pub mime: Option<String>,
    pub file_name: Option<String>,
    pub size: Option<u64>,
}

fn nonempty(s: Option<&String>) -> Option<String> {
    s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn quoted(ctx: &MessageField<wa::ContextInfo>) -> Option<String> {
    ctx.as_option().and_then(|c| c.stanza_id.clone()).filter(|s| !s.is_empty())
}

pub fn extract(message: &wa::Message) -> Extracted {
    let m = message.get_base_message();

    if let Some(p) = m.protocol_message.as_option() {
        use wa::message::protocol_message::Type;
        let target = p.key.as_option().and_then(|k| k.id.clone());
        return match (p.r#type, target) {
            (Some(Type::REVOKE), Some(target_id)) => Extracted::Revoke { target_id },
            (Some(Type::MESSAGE_EDIT), Some(target_id)) => {
                let new_text = p
                    .edited_message
                    .as_option()
                    .and_then(|e| {
                        let e = e.get_base_message();
                        e.text_content()
                            .map(str::to_string)
                            .or_else(|| e.get_caption().map(str::to_string))
                    })
                    .unwrap_or_default();
                Extracted::Edit { target_id, new_text }
            }
            _ => Extracted::Ignore,
        };
    }

    if let Some(text) = nonempty(m.conversation.as_ref()) {
        return Extracted::Message(Content {
            kind: "text",
            text: Some(text),
            ..Default::default()
        });
    }
    if let Some(t) = m.extended_text_message.as_option() {
        let mut text = nonempty(t.text.as_ref()).unwrap_or_default();
        if let Some(title) = nonempty(t.title.as_ref()) {
            // Link previews: keep the title searchable.
            text = format!("{text}\n[link preview: {title}]");
        }
        return Extracted::Message(Content {
            kind: "text",
            text: Some(text),
            quoted_id: quoted(&t.context_info),
            media: None,
        });
    }
    if let Some(i) = m.image_message.as_option() {
        return Extracted::Message(Content {
            kind: "image",
            text: nonempty(i.caption.as_ref()),
            quoted_id: quoted(&i.context_info),
            media: Some(MediaMeta {
                mime: i.mimetype.clone(),
                file_name: None,
                size: i.file_length,
            }),
        });
    }
    if let Some(v) = m.video_message.as_option().or(m.ptv_message.as_option()) {
        return Extracted::Message(Content {
            kind: "video",
            text: nonempty(v.caption.as_ref()),
            quoted_id: quoted(&v.context_info),
            media: Some(MediaMeta {
                mime: v.mimetype.clone(),
                file_name: None,
                size: v.file_length,
            }),
        });
    }
    if let Some(a) = m.audio_message.as_option() {
        return Extracted::Message(Content {
            kind: if a.ptt == Some(true) { "voice" } else { "audio" },
            text: a.seconds.map(|s| format!("({s}s)")),
            quoted_id: quoted(&a.context_info),
            media: Some(MediaMeta {
                mime: a.mimetype.clone(),
                file_name: None,
                size: a.file_length,
            }),
        });
    }
    if let Some(d) = m.document_message.as_option() {
        let file_name = nonempty(d.file_name.as_ref()).or_else(|| nonempty(d.title.as_ref()));
        let caption = nonempty(d.caption.as_ref());
        let text = match (&caption, &file_name) {
            (Some(c), Some(f)) => Some(format!("{c}\n[file: {f}]")),
            (Some(c), None) => Some(c.clone()),
            (None, Some(f)) => Some(format!("[file: {f}]")),
            (None, None) => None,
        };
        return Extracted::Message(Content {
            kind: "document",
            text,
            quoted_id: quoted(&d.context_info),
            media: Some(MediaMeta {
                mime: d.mimetype.clone(),
                file_name,
                size: d.file_length,
            }),
        });
    }
    if let Some(s) = m.sticker_message.as_option() {
        return Extracted::Message(Content {
            kind: "sticker",
            text: None,
            quoted_id: quoted(&s.context_info),
            media: Some(MediaMeta {
                mime: s.mimetype.clone(),
                file_name: None,
                size: s.file_length,
            }),
        });
    }
    if let Some(l) = m.location_message.as_option() {
        let mut text = format!(
            "Location: {:.6}, {:.6}",
            l.degrees_latitude.unwrap_or_default(),
            l.degrees_longitude.unwrap_or_default()
        );
        if let Some(name) = nonempty(l.name.as_ref()) {
            text.push_str(&format!(" ({name})"));
        }
        return Extracted::Message(Content {
            kind: "location",
            text: Some(text),
            quoted_id: quoted(&l.context_info),
            media: None,
        });
    }
    if let Some(l) = m.live_location_message.as_option() {
        return Extracted::Message(Content {
            kind: "location",
            text: Some(format!(
                "Live location: {:.6}, {:.6}",
                l.degrees_latitude.unwrap_or_default(),
                l.degrees_longitude.unwrap_or_default()
            )),
            ..Default::default()
        });
    }
    if let Some(c) = m.contact_message.as_option() {
        return Extracted::Message(Content {
            kind: "contact",
            text: Some(contact_text(c.display_name.as_deref(), c.vcard.as_deref())),
            quoted_id: quoted(&c.context_info),
            media: None,
        });
    }
    if let Some(ca) = m.contacts_array_message.as_option() {
        let text = ca
            .contacts
            .iter()
            .map(|c| contact_text(c.display_name.as_deref(), c.vcard.as_deref()))
            .collect::<Vec<_>>()
            .join("\n");
        return Extracted::Message(Content {
            kind: "contact",
            text: Some(text),
            ..Default::default()
        });
    }
    if let Some(r) = m.reaction_message.as_option() {
        return match r.key.as_option().and_then(|k| k.id.clone()).filter(|id| !id.is_empty()) {
            Some(target_id) => Extracted::Reaction {
                target_id,
                emoji: r.text.clone().unwrap_or_default().trim().to_string(),
            },
            None => Extracted::Ignore,
        };
    }
    if let Some(poll) = m
        .poll_creation_message
        .as_option()
        .or(m.poll_creation_message_v2.as_option())
        .or(m.poll_creation_message_v3.as_option())
    {
        let options = poll
            .options
            .iter()
            .filter_map(|o| o.option_name.clone())
            .collect::<Vec<_>>()
            .join(" | ");
        return Extracted::Message(Content {
            kind: "poll",
            text: Some(format!(
                "Poll: {}\nOptions: {options}",
                poll.name.clone().unwrap_or_default()
            )),
            ..Default::default()
        });
    }
    if let Some(e) = m.event_message.as_option() {
        return Extracted::Message(Content {
            kind: "event",
            text: Some(format!(
                "Event: {}{}",
                e.name.clone().unwrap_or_default(),
                e.description
                    .as_deref()
                    .map(|d| format!("\n{d}"))
                    .unwrap_or_default()
            )),
            ..Default::default()
        });
    }
    if let Some(g) = m.group_invite_message.as_option() {
        return Extracted::Message(Content {
            kind: "group_invite",
            text: Some(format!(
                "Group invite: {}{}",
                g.group_name.clone().unwrap_or_default(),
                g.caption
                    .as_deref()
                    .map(|c| format!("\n{c}"))
                    .unwrap_or_default()
            )),
            ..Default::default()
        });
    }
    // Anything else with user-visible text (templates, buttons, ...).
    if let Some(text) = m.text_content().or_else(|| m.get_caption()) {
        return Extracted::Message(Content {
            kind: "text",
            text: Some(text.to_string()),
            ..Default::default()
        });
    }
    Extracted::Ignore
}

fn contact_text(name: Option<&str>, vcard: Option<&str>) -> String {
    let phones: Vec<&str> = vcard
        .unwrap_or_default()
        .lines()
        .filter(|l| l.to_ascii_uppercase().starts_with("TEL"))
        .filter_map(|l| l.rsplit(':').next())
        .collect();
    format!(
        "Contact card: {} {}",
        name.unwrap_or("(no name)"),
        if phones.is_empty() {
            String::new()
        } else {
            format!("({})", phones.join(", "))
        }
    )
}

/// The downloadable media payload of a message, if any.
pub fn downloadable(message: &wa::Message) -> Option<&dyn Downloadable> {
    let m = message.get_base_message();
    if let Some(i) = m.image_message.as_option() {
        return Some(i);
    }
    if let Some(v) = m.video_message.as_option() {
        return Some(v);
    }
    if let Some(v) = m.ptv_message.as_option() {
        return Some(v);
    }
    if let Some(a) = m.audio_message.as_option() {
        return Some(a);
    }
    if let Some(d) = m.document_message.as_option() {
        return Some(d);
    }
    if let Some(s) = m.sticker_message.as_option() {
        return Some(s);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_extended_text() {
        assert_eq!(
            extract(&wa::Message::text("hi")),
            Extracted::Message(Content { kind: "text", text: Some("hi".into()), ..Default::default() })
        );
        let mut m = wa::Message::default();
        m.extended_text_message = MessageField::some({
            let mut t = wa::message::ExtendedTextMessage::default();
            t.text = Some("reply".into());
            t.context_info = MessageField::some({
                let mut c = wa::ContextInfo::default();
                c.stanza_id = Some("ORIG".into());
                c
            });
            t
        });
        match extract(&m) {
            Extracted::Message(c) => {
                assert_eq!(c.text.as_deref(), Some("reply"));
                assert_eq!(c.quoted_id.as_deref(), Some("ORIG"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn media_and_documents() {
        let mut m = wa::Message::default();
        m.document_message = MessageField::some({
            let mut d = wa::message::DocumentMessage::default();
            d.file_name = Some("report.pdf".into());
            d.mimetype = Some("application/pdf".into());
            d.file_length = Some(1234);
            d.direct_path = Some("/v/t62/x".into());
            d
        });
        match extract(&m) {
            Extracted::Message(c) => {
                assert_eq!(c.kind, "document");
                assert_eq!(c.text.as_deref(), Some("[file: report.pdf]"));
                let media = c.media.unwrap();
                assert_eq!(media.size, Some(1234));
                assert_eq!(media.file_name.as_deref(), Some("report.pdf"));
            }
            other => panic!("{other:?}"),
        }
        assert!(downloadable(&m).is_some());
        assert!(downloadable(&wa::Message::text("x")).is_none());
    }

    #[test]
    fn revoke_and_edit() {
        use wa::message::protocol_message::Type;
        let mut m = wa::Message::default();
        m.protocol_message = MessageField::some({
            let mut p = wa::message::ProtocolMessage::default();
            p.r#type = Some(Type::REVOKE);
            p.key = MessageField::some({
                let mut k = wa::MessageKey::default();
                k.id = Some("X1".into());
                k
            });
            p
        });
        assert_eq!(extract(&m), Extracted::Revoke { target_id: "X1".into() });

        let mut p = m.protocol_message.take().unwrap();
        p.r#type = Some(Type::MESSAGE_EDIT);
        p.edited_message = MessageField::some(wa::Message::text("fixed typo"));
        m.protocol_message = MessageField::some(p);
        assert_eq!(
            extract(&m),
            Extracted::Edit { target_id: "X1".into(), new_text: "fixed typo".into() }
        );
    }

    #[test]
    fn reactions_are_not_messages() {
        let mut m = wa::Message::default();
        m.reaction_message = MessageField::some({
            let mut r = wa::message::ReactionMessage::default();
            r.key = MessageField::some({
                let mut k = wa::MessageKey::default();
                k.id = Some("T1".into());
                k
            });
            r.text = Some("👍".into());
            r
        });
        assert_eq!(extract(&m), Extracted::Reaction { target_id: "T1".into(), emoji: "👍".into() });
        let mut r = m.reaction_message.take().unwrap();
        r.text = Some(String::new());
        m.reaction_message = MessageField::some(r);
        assert_eq!(extract(&m), Extracted::Reaction { target_id: "T1".into(), emoji: String::new() });
    }

    #[test]
    fn empty_message_is_ignored() {
        assert_eq!(extract(&wa::Message::default()), Extracted::Ignore);
    }
}
