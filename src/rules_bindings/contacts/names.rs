use crate::rule_state::contacts::names;

pub fn generated_name(user_id: String) -> String {
    names::generated(&user_id)
}

pub fn is_generated_name(name: String, user_id: String) -> bool {
    names::is_generated(&name, &user_id)
}

pub fn shown_name(
    alias: Option<String>,
    display_name: String,
    username: String,
    user_id: String,
) -> String {
    names::shown(alias.as_deref(), &display_name, &username, &user_id)
}
