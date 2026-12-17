use crate::rule_state::sending::device_set;

pub fn device_set_named(answers: Vec<Vec<String>>) -> Vec<String> {
    device_set::named(&answers).into_iter().collect()
}

pub fn device_set_should_ask(named: Vec<String>, already_asked: Option<Vec<String>>) -> bool {
    let named = named.into_iter().collect();
    let asked = already_asked.map(|a| a.into_iter().collect());
    device_set::should_ask(&named, asked.as_ref())
}
