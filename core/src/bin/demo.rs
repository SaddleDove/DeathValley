use serde::Deserialize;

#[derive(Deserialize)]
struct DemoResult {
    title: String,
    lines: Vec<String>,
    ok: bool,
}

fn main() {
    let report = deathvalley_core::run_demo_json();
    let sections: Vec<DemoResult> = serde_json::from_str(&report).expect("valid demo report");
    let mut failed = 0;
    for section in sections {
        println!("\n{}", "=".repeat(72));
        println!("{} [{}]", section.title, if section.ok { "PASS" } else { "CHECK" });
        println!("{}", "=".repeat(72));
        for line in section.lines {
            println!("{}", line);
        }
        if !section.ok {
            failed += 1;
        }
    }
    if failed > 0 {
        println!("\nDemo complete. {} section(s) did not pass.", failed);
        std::process::exit(1);
    }
    println!("\nDemo complete. Queer-native identity primitives verified.");
}
