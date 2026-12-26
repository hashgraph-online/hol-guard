use super::safe_status_fact;

fn words(command: &str) -> (String, Vec<String>) {
    let mut parts = command.split_whitespace().map(str::to_string);
    let basename = parts.next().expect("a command word");
    (basename, parts.collect())
}

fn admits(command: &str) -> bool {
    let (basename, arguments) = words(command);
    safe_status_fact(&basename, &arguments)
}

#[test]
fn a_status_reader_prints_counters_samples_or_login_sessions() {
    for command in [
        "w",
        "w -h",
        "who",
        "who -a",
        "who am i",
        "last",
        "last -5",
        "last -n 5",
        "last builder",
        "vm_stat",
        "vm_stat 1",
        "vmstat 1 5",
        "vmstat -s",
        "iostat -c 2",
        "iostat -w 1 -c 3",
        "iostat -x -d 2 3",
        "mpstat -P ALL",
        "mpstat -A",
        "pidstat -u -p ALL",
        "top -l 1",
        "top -l 1 -o cpu",
        "top -b -n 1",
        "top -b -n1",
    ] {
        assert!(admits(command), "{command} reads a host status counter");
    }
}

#[test]
fn a_spelling_that_opens_a_file_takes_the_terminal_or_asks_about_a_unit_stays_reviewed() {
    for command in [
        "top",
        "top -o cpu",
        "top -l 0",
        "top -l 4294967296",
        "top -b",
        "top -b -n 0",
        "last -f /var/log/wtmp.1",
        "last -F",
        "last ../operator",
        "who /var/run/utmp",
        "w --output report.txt",
        "vm_stat -o counters.txt",
        "iostat -o /var/log/io.out",
        "iostat +f samples -p ALL",
        "mpstat +d 2",
        "vmstat -f ../operator/.ssh/config",
        "mpstat --outfile=report.txt",
        "systemctl status web-api.service",
        "systemctl is-active web-api.service",
        "systemctl start web-api.service",
    ] {
        assert!(
            !admits(command),
            "{command} opens a file, holds the terminal or reports on a unit"
        );
    }
}

#[test]
fn memory_processor_and_power_readers_print_counters() {
    for command in [
        "memory_pressure",
        "hostinfo",
        "free",
        "free -h",
        "free -m -t",
        "free --mebi --wide",
        "free -h -s 1 -c 3",
        "free --seconds 2 --count 2",
        "lscpu",
        "lscpu -e",
        "lscpu --json --online",
        "pmset -g",
        "pmset -g batt",
        "pmset -g therm",
        "pmset -g assertions",
        "pmset -g live",
        "pmset -g ps",
        "pmset -g sysload",
        "pmset -g adapter",
        "top -l 1 -n 0",
        "top -l 1 -n 5 -o mem",
        "top -l 1 -n0",
    ] {
        assert!(admits(command), "{command} reads a host status counter");
    }
    for command in [
        // memory_pressure allocates memory or simulates pressure with any option.
        "memory_pressure -l critical",
        "memory_pressure -S -l warn",
        "memory_pressure -p 10",
        "memory_pressure -s 5",
        "hostinfo extra",
        // A repeat with no count never ends.
        "free -s 1",
        "free --seconds 2",
        "free -c 0",
        "free -s ../x -c 2",
        "free -c",
        "free notes.txt",
        // `-s DIR` reads another system root.
        "lscpu -s /mnt/root",
        "lscpu --sysroot /mnt/root",
        // Every other pmset form changes power settings.
        "pmset -a sleep 0",
        "pmset sleepnow",
        "pmset -g batt extra",
        "pmset -g ../x",
        "pmset -g -a",
        // Streaming or unknown getters are not bounded status reports.
        "pmset -g pslog",
        "pmset -g rawlog",
        "pmset -g thermlog",
        "pmset -g assertionslog",
        "pmset -g sysloadlog",
        "pmset -g uuidlog",
        "pmset -g unknown",
        // Without `-l` the run is Linux top, whose `-n 0` never ends.
        "top -b -n 0",
        "top -n 0",
        "top -l 0 -n 0",
    ] {
        assert!(
            !admits(command),
            "{command} changes state, repeats forever or opens a file"
        );
    }
}
