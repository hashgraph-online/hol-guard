use serde_json::json;

fn action(command: &str) -> String {
    decided(command).0
}

fn decided(command: &str) -> (String, String) {
    decided_with(command, &[])
}

/// The action and reason for a Bash call with the execution environment a
/// real hook stamps, so the runner's own variables never reach the proof.
fn decided_with(command: &str, names: &[&str]) -> (String, String) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let root = root.to_str().unwrap();
    // The envelope folds a model error into a review, which a rejection
    // case would count as a pass, so the command must evaluate cleanly.
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    if let Err(error) =
        crate::pretool::evaluate_pre_tool_with_context(&request, Some(root), Some(root))
    {
        panic!("evaluation failed for `{command}`: {error}");
    }
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        environment_digest: "0".repeat(64),
        home: Some(root.to_owned()),
        ..Default::default()
    };
    let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        crate::pretool::PathContext {
            home_dir: Some(root),
            cwd: Some(root),
            ..crate::pretool::PathContext::default()
        },
        Some(&environment),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_metadata_query_on_a_media_file_needs_no_review() {
    for command in [
        "ffprobe out/clip.mp4",
        "ffprobe -hide_banner out/clip.mp4",
        "ffprobe -v error -show_entries format=duration -of csv=p=0 out/clip.mp4",
        "ffprobe -v error -show_entries stream=codec_name,width,height,duration:format=duration,size -of default=noprint_wrappers=1 out/clip.mp4",
        "ffprobe -v quiet -print_format json -show_format -show_streams out/clip.mov",
        "ffprobe -v error -select_streams v:0 -count_frames -show_entries stream=nb_read_frames -of csv=p=0 out/clip.webm",
        "ffprobe -loglevel error -show_streams -i out/voice.wav",
        "ffprobe -v error -show_frames -read_intervals %+#1 out/clip.mkv",
        "ffprobe -v error -show_entries format_tags=title -of json out/Track.MP3",
        "ffprobe -probesize 5000000 -analyzeduration 1000000 -show_format out/clip.mp4",
        "mediainfo out/clip.mp4",
        "mediainfo --Output=JSON out/clip.mp4",
        "mediainfo -f out/clip.mp4 out/voice.m4a",
        "mediainfo '--Inform=Video;%Width%x%Height%' out/clip.mp4",
        "mediainfo '--Output=General;%Duration%' out/clip.mp4",
        "soxi out/voice.wav",
        "soxi -D out/voice.flac",
        "mdls out/clip.mov",
        "mdls -name kMDItemDurationSeconds out/clip.mov",
        "mdls -raw -name kMDItemPixelWidth -name kMDItemPixelHeight shots/screen.png",
        "afinfo out/voice.caf",
        "afinfo -b out/voice.m4a",
        "sips -g pixelWidth -g pixelHeight shots/screen.png",
        "sips --getProperty format shots/screen.heic",
        "ffprobe out/clip.mp4 2>&1 | head -20",
        "ls out && ffprobe -v error -show_format out/clip.mp4",
    ] {
        assert_eq!(action(command), "allow", "{command}");
    }
}

#[test]
fn a_media_tool_that_writes_or_reaches_further_keeps_the_review() {
    for command in [
        // A file the program writes.
        "ffprobe -report out/clip.mp4",
        "mdls -plist out.plist out/clip.mov",
        "mediainfo --LogFile=log.txt out/clip.mp4",
        "sips -Z 640 shots/screen.png --out small.png",
        "sips -s format jpeg shots/screen.png",
        "sips -g pixelWidth shots/screen.png --out copy.png",
        "sips shots/screen.png",
        // A demuxer, protocol or playlist that opens other inputs.
        "ffprobe -f lavfi -i testsrc",
        "ffprobe -f concat -i list.txt",
        "ffprobe http://example.invalid/clip.mp4",
        "ffprobe concat:a.mp4|b.mp4",
        "ffprobe file:out/clip.mp4",
        "ffprobe out/stream.m3u8",
        "ffprobe -i out/session.sdp",
        "ffprobe -protocol_whitelist file,http -i out/clip.mp4",
        "ffprobe -",
        "ffprobe -i pipe:0",
        "mediainfo --Inform=file://template.txt out/clip.mp4",
        "mediainfo https://example.invalid/clip.mp4",
        // Packet payloads print the bytes a demuxer followed.
        "ffprobe -show_packets -show_data out/clip.mp4",
        "ffprobe -show_data_hash sha256 -show_packets out/clip.mp4",
        "ffprobe -show_entries packet=data out/clip.mp4",
        // A name that is not a media file, or a sensitive one.
        "ffprobe Cargo.toml",
        "mediainfo ~/.ssh/id_ed25519",
        "ffprobe ~/.ssh/id_ed25519.png",
        "mdls ~/.aws/credentials",
        "soxi .env",
        // A quoted `~` stays literal, so the file opened is not the one
        // the read screen expanded and checked.
        "sips -g pixelWidth '~/clip.png'",
        "ffprobe \"~/out/clip.mp4\"",
        "mdls -name kMDItemDurationSeconds \\~/out/clip.mov",
        // `FFREPORT` writes the report `-report` would.
        "FFREPORT=1 ffprobe out/clip.mp4",
        "env FFREPORT=file=r.log ffprobe out/clip.mp4",
        // A program outside the set.
        "exiftool -overwrite_original -all= shots/screen.png",
    ] {
        let (action, reason) = decided(command);
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}

#[test]
fn a_stamped_ffreport_name_keeps_ffprobe_reviewed() {
    let command = "ffprobe -show_format out/clip.mp4";
    assert_eq!(decided_with(command, &[]).0, "allow");
    for name in ["FFREPORT", "ffreport"] {
        let (action, reason) = decided_with(command, &[name]);
        assert_ne!(action, "allow", "{name}: {reason}");
    }
    // The variable is ffprobe's own; the other printers ignore it.
    assert_eq!(
        decided_with("mediainfo out/clip.mp4", &["FFREPORT"]).0,
        "allow"
    );
}

#[test]
fn an_inherited_ffreport_keeps_ffprobe_reviewed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let root = root.to_str().unwrap();
    let arguments = vec!["-show_format".to_owned(), "out/clip.mp4".to_owned()];
    let context = |ffreport_absent| crate::pretool::PathContext {
        home_dir: Some(root),
        cwd: Some(root),
        shell_home_matches: true,
        ffreport_absent,
        ..Default::default()
    };
    assert!(super::safe_media_arguments(
        "ffprobe",
        &arguments,
        context(true)
    ));
    assert!(!super::safe_media_arguments(
        "ffprobe",
        &arguments,
        context(false)
    ));
    // The variable is ffprobe's own; the other printers ignore it.
    let arguments = vec!["out/clip.mp4".to_owned()];
    assert!(super::safe_media_arguments(
        "mediainfo",
        &arguments,
        context(false)
    ));
}
