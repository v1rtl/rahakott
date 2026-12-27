use super::client;
use crate::{cli, config::Paths, daemon::ControlError, queue::Item};
use anyhow::{Result, ensure};
use serde_json::{Value, json};

pub struct Action {
    pub method: &'static str,
    pub params: Value,
    pub title: String,
    pub details: String,
    pub passwords: Vec<String>,
    pub ledger: bool,
}

impl Action {
    pub fn new(method: &'static str, params: Value, title: String) -> Self {
        Self { method, params, title, details: String::new(), passwords: vec![], ledger: false }
    }

    pub fn password(&mut self, password: String) {
        let address = self.passwords.remove(0);
        if self.params["passwords"].is_object() {
            self.params["passwords"][address] = Value::String(password);
        } else {
            self.params["password"] = Value::String(password);
        }
    }

    pub async fn submit(mut self, paths: Paths, instance: String) -> Result<String> {
        let mut c = client::connect(&paths, &instance).await?;
        let select = self.params.as_object_mut().and_then(|p| p.remove("select"));
        let request = self.params["id"].as_u64();
        let result = match c.call(self.method, self.params).await {
            Err(e) if e.code == ControlError::PENDING => return Ok(e.message),
            Err(e) if e.code == ControlError::TRANSPORT => {
                let Some(id) = request else { return Err(e.into()) };
                if let Ok(state) = client::request_state(&paths, &instance, id).await {
                    anyhow::bail!("#{id} outcome unknown ({state}) · verify before retrying");
                }
                return Err(e.into());
            }
            result => result?,
        };
        if self.method == "unlock" {
            let target = select.as_ref().and_then(Value::as_str).or_else(|| result["addresses"][0].as_str());
            c.call("select", json!({"target":target})).await?;
        }
        let hash = result["hash"].as_str().unwrap_or_default();
        Ok(format!("{} · done {hash}", self.title))
    }
}

pub fn details(item: &Item, rows: &[(String, String)]) -> String {
    let account = item.account.map(|a| a.to_string()).unwrap_or_default();
    let mut text = format!(
        "#{}  {}  {}  {} ({})\n{}\n{}\n",
        item.id,
        crate::rpc::origin_label(&item.origin),
        item.method,
        item.chain,
        item.chain_id,
        account,
        item.summary
    );
    for (key, value) in rows {
        text.push_str(&format!("\n{key}: {value}"));
    }
    for note in &item.history {
        text.push_str(&format!("\n• {note}"));
    }
    text
}

pub async fn preview(paths: Paths, instance: String, item: Item, execute: bool) -> Result<Action> {
    let mut c = client::connect(&paths, &instance).await?;
    let id = item.id;
    let preview = c.call("queue_approve", json!({"id":id,"revision":item.revision,"dryRun":true})).await?;
    let action = prepare(&item, &preview, execute)?;
    if execute {
        let mut params = action.params.clone();
        params["dryRun"] = json!(true);
        c.call("queue_approve", params).await?;
    }
    Ok(action)
}

pub(super) fn prepare(item: &Item, preview: &Value, execute: bool) -> Result<Action> {
    let id = item.id;
    cli::check_simulation(item, preview, false)?;
    let mut action = Action::new("queue_approve", json!({"id":id,"revision":item.revision}), format!("Approve #{id}"));
    let rows = match preview.get("details") {
        Some(v) => serde_json::from_value(v.clone())?,
        None => item.details.clone(),
    };
    for warning in preview["warnings"].as_array().into_iter().flatten() {
        action.details.push_str(&format!("Warning: {}\n", warning.as_str().unwrap_or_default()));
    }
    let proposer = &preview["safe"]["proposer"];
    if !proposer.is_null() {
        ensure!(!execute, "A proposer request cannot execute the transaction");
        let address = proposer["address"].as_str().ok_or_else(|| anyhow::anyhow!("Missing Safe proposer address"))?;
        action.title = format!("Propose #{id}");
        action.params["proposeAs"] = json!(address);
        action.params["passwords"] = json!({});
        action.details.push_str(&format!("Propose as {address} without signing as an owner\n"));
        if proposer["registered"] == false {
            action.details.push_str("Warning: this proposer isn't registered with the Safe Transaction Service\n");
        }
        if proposer["needsPassword"] == true {
            action.passwords.push(address.to_owned());
        }
        action.ledger = proposer["ledger"] == true;
    } else if let Some(safe) = preview.get("safe") {
        let signers = safe["signers"].as_array().cloned().unwrap_or_default();
        action.params["passwords"] = json!({});
        action.params["signers"] = json!(signers);
        action.title = format!("Sign #{id}");
        let mut participants = vec![];
        for owner in safe["local"].as_array().into_iter().flatten() {
            if signers.contains(&owner["address"]) {
                participants.push(owner);
                action.details.push_str(&format!("Sign as {}\n", owner["address"]));
            }
        }
        if execute {
            ensure!(safe["message"] != true, "Safe messages can only be signed");
            action.title = format!("Execute #{id}");
            let payer = safe["executors"].as_array().into_iter().flatten().find(|e| e["funded"] == true);
            let relay = &safe["relay"];
            let executor = if let Some(payer) = payer {
                participants.push(payer);
                payer["address"].clone()
            } else {
                ensure!(
                    relay.is_object() && relay["remaining"].as_u64() != Some(0),
                    "No funded executor or relay available"
                );
                json!("relay")
            };
            ensure!(safe["enough"] == true, "More owner signatures needed before execution");
            action.details.push_str(&format!("Execute via {executor}\n"));
            action.params["execute"] = executor;
        } else if safe["message"] == true && signers.is_empty() && safe["enough"] == true {
            action.title = format!("Return signed message #{id}");
        } else if safe["message"] == true && safe["service"] == true
            && safe["unshared"].as_array().is_some_and(|owners| !owners.is_empty())
        {
            if signers.is_empty() {
                action.title = format!("Retry publication #{id}");
            }
            action.details.push_str(&format!("Publish retained Safe message signatures: {}\n", safe["unshared"]));
        } else {
            ensure!(!signers.is_empty(), "No local signer needed or available");
        }
        for p in participants {
            let address = p["address"].as_str().unwrap_or_default().to_owned();
            if p["needsPassword"] == true && !action.passwords.contains(&address) {
                action.passwords.push(address);
            }
            action.ledger |= p["ledger"] == true;
        }
    } else {
        ensure!(!execute, "Only Safe transactions can be executed");
        if preview["needsPassword"] == true {
            action.passwords.push(item.account.map(|a| a.to_string()).unwrap_or_default());
        }
        action.ledger = preview["ledger"] == true;
    }
    action.details.push_str(&details(item, &rows));
    for change in preview["changes"].as_array().into_iter().flatten() {
        action.details.push_str(&format!("\nEdit: {change}"));
    }
    Ok(action)
}
