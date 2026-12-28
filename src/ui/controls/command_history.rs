use cpui::{Key, Response, Ui};

const COMMAND_HISTORY_LIMIT: usize = 2000;

pub(crate) fn remember_command(history: &mut Vec<String>, command: &str) {
    let command = command.trim();
    if command.is_empty() {
        return;
    }
    if history
        .last()
        .is_none_or(|last| !last.eq_ignore_ascii_case(command))
    {
        history.push(command.to_owned());
        if history.len() > COMMAND_HISTORY_LIMIT {
            history.drain(..history.len() - COMMAND_HISTORY_LIMIT);
        }
    }
}

pub(crate) fn handle_history_keys(
    ui: &mut Ui<'_>,
    input: &mut String,
    response: &Response,
    history: &[String],
    index: &mut Option<usize>,
) -> bool {
    if !response.focused() {
        return false;
    }
    let mut changed = false;
    if ui.take_key(Key::Up) && !history.is_empty() {
        let next = match *index {
            Some(current) => current.saturating_sub(1),
            None => history.len() - 1,
        };
        *index = Some(next);
        *input = history.get(next).cloned().unwrap_or_default();
        changed = true;
    }
    if ui.take_key(Key::Down)
        && let Some(current) = *index
    {
        if current + 1 < history.len() {
            let next = current + 1;
            *index = Some(next);
            *input = history.get(next).cloned().unwrap_or_default();
        } else {
            *index = None;
            input.clear();
        }
        changed = true;
    }
    if changed {
        let end = input.len();
        ui.select_text(response, end..end);
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_command_skips_empty_and_adjacent_duplicates() {
        let mut history = Vec::new();
        remember_command(&mut history, "  ");
        remember_command(&mut history, "db 0x1000");
        remember_command(&mut history, "db 0x1000");
        remember_command(&mut history, "DB 0x1000");
        remember_command(&mut history, "dq 0x2000");
        assert_eq!(history, vec!["db 0x1000", "dq 0x2000"]);
    }
}
