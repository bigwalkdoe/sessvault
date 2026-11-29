use crate::error::{Result, SessvaultError};
use chromiumoxide::page::Page;
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, Deserialize)]
pub struct Step {
    pub action: String,
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub ms: Option<u64>,
}

pub async fn run_steps(page: &Page, steps: &[Step]) -> Result<()> {
    if steps.len() > 20 {
        return Err(SessvaultError::PolicyDenied(
            "too many steps (max 20)".into(),
        ));
    }
    for (i, step) in steps.iter().enumerate() {
        match step.action.as_str() {
            "click" => {
                let sel = step.selector.as_deref().ok_or_else(|| {
                    SessvaultError::Browser(format!("step {}: click requires selector", i))
                })?;
                let el = tokio::time::timeout(Duration::from_secs(10), page.find_element(sel))
                    .await
                    .map_err(|_| SessvaultError::Timeout(format!("step {}: selector timeout", i)))?
                    .map_err(|e| SessvaultError::Browser(format!("step {}: {}", i, e)))?;
                el.click()
                    .await
                    .map_err(|e| SessvaultError::Browser(format!("step {}: {}", i, e)))?;
            }
            "fill" => {
                let sel = step.selector.as_deref().ok_or_else(|| {
                    SessvaultError::Browser(format!("step {}: fill requires selector", i))
                })?;
                let val = step.value.as_deref().unwrap_or("");
                let el = tokio::time::timeout(Duration::from_secs(10), page.find_element(sel))
                    .await
                    .map_err(|_| SessvaultError::Timeout(format!("step {}: selector timeout", i)))?
                    .map_err(|e| SessvaultError::Browser(format!("step {}: {}", i, e)))?;
                // clear then type
                el.click()
                    .await
                    .map_err(|e| SessvaultError::Browser(format!("step {}: {}", i, e)))?;
                // select all + delete via JS, then type
                let _ = page.evaluate(format!(
                    "(() => {{ const el = document.querySelector({}); if (el) {{ el.value = ''; el.dispatchEvent(new Event('input', {{bubbles:true}})); }} }})()",
                    serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into())
                )).await;
                el.type_str(val)
                    .await
                    .map_err(|e| SessvaultError::Browser(format!("step {}: {}", i, e)))?;
            }
            "press" => {
                let key = step.value.as_deref().ok_or_else(|| {
                    SessvaultError::Browser(format!("step {}: press requires value", i))
                })?;
                if let Some(sel) = step.selector.as_deref() {
                    let el = tokio::time::timeout(Duration::from_secs(10), page.find_element(sel))
                        .await
                        .map_err(|_| {
                            SessvaultError::Timeout(format!("step {}: selector timeout", i))
                        })?
                        .map_err(|e| SessvaultError::Browser(format!("step {}: {}", i, e)))?;
                    el.press_key(key)
                        .await
                        .map_err(|e| SessvaultError::Browser(format!("step {}: {}", i, e)))?;
                } else {
                    // Best-effort key press on active element via JS
                    let js = format!(
                        "(() => {{ const k={k}; const t=document.activeElement||document.body; ['keydown','keypress','keyup'].forEach(type=>t.dispatchEvent(new KeyboardEvent(type,{{key:k,bubbles:true}}))); }})()",
                        k = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into())
                    );
                    let _ = page.evaluate(js).await;
                }
            }
            "wait" => {
                let ms = step.ms.unwrap_or(500).min(10_000);
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            other => {
                return Err(SessvaultError::Browser(format!(
                    "step {}: unknown action '{}'",
                    i, other
                )));
            }
        }
    }
    Ok(())
}
