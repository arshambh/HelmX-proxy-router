use std::collections::BTreeMap;
use sysinfo::{ProcessesToUpdate, System};

#[derive(Debug, Clone)]
pub struct RunningProcess {
    pub name: String,
    pub path: Option<String>,
    pub count: usize,
}

pub fn list_running_processes() -> Vec<RunningProcess> {
    let Ok(mut sys) = System::new() else {
        return Vec::new();
    };
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut grouped: BTreeMap<(String, String), RunningProcess> = BTreeMap::new();

    for process in sys.processes().values() {
        let name = process.name().to_string_lossy().trim().to_string();
        if name.is_empty() {
            continue;
        }
        let path = process
            .exe()
            .map(|p| p.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty());

        let key = (
            name.to_lowercase(),
            path.as_deref().unwrap_or("").to_lowercase(),
        );

        grouped
            .entry(key)
            .and_modify(|item| item.count += 1)
            .or_insert_with(|| RunningProcess { name, path, count: 1 });
    }

    let mut items: Vec<RunningProcess> = grouped.into_values().collect();
    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    items
}
