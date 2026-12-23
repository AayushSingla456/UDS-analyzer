use std::sync::atomic::AtomicBool;
use trace_core::parser::{parse_file_indexed, parse_file_streaming, FrameIndex, TraceSource};

fn progress_cb(frames: u64, bytes: u64, total: u64) {
    if frames % 100 == 0 {
        println!("  Progress: {} frames, {} bytes / {} bytes", frames, bytes, total);
    }
}

fn cancel_cb() -> bool {
    false
}

fn main() {
    println!("Testing indexed parsing...");
    let cancel = AtomicBool::new(false);
    let index = trace_core::parser::parse_file_indexed(
        &std::path::PathBuf::from("test.txt"),
        Some(|frames, bytes, total| {
            if frames % 100 == 0 {
                println!("  Progress: {} frames, {} bytes / {} bytes", frames, bytes, total);
            }
        }),
        Some(&std::sync::atomic::AtomicBool::new(false)),
    ).expect("Failed to build index");

    println!("Index built: {} frames, {} us duration", index.total_frames(), index.duration_us());
    println!("Parser: {}", index.parser_name());

    for i in 0..index.total_frames() as usize {
        let frame = index.get_frame(i).expect("Failed to get frame");
        println!("  Frame {}: ID=0x{:08X}, ext={}, DLC={}, data={:02X?}", 
                 frame.seq, frame.id, frame.extended, frame.dlc(), frame.data);
    }

    let uds_ids = index.find_frames(|e| e.id == 0x7E2 || e.id == 0x7EA);
    println!("UDS frames found at indices: {:?}", uds_ids);

    let source = TraceSource::Indexed(index);
    println!("TraceSource: {} frames, {} us duration", source.total_frames(), source.duration_us());
    let frame = source.get_frame(0).unwrap();
    println!("First frame: ID=0x{:08X}, data={:02X?}", frame.id, frame.data);

    println!("\nTesting streaming parser...");
    let mut streaming = trace_core::parser::parse_file_streaming(
        &std::path::PathBuf::from("test.txt"),
        Some(|frames, bytes, total| {
            if frames % 100 == 0 {
                println!("  Streaming: {} frames, {} bytes / {} bytes", frames, bytes, total);
            }
        }),
        Some(cancel_cb),
    ).expect("Failed to create streaming parser");

    let mut count = 0;
    loop {
        match streaming.next_frame() {
            Ok(Some(frame)) => {
                count += 1;
                println!("  Stream frame {}: ID=0x{:08X}, ext={}, DLC={}", 
                         frame.seq, frame.id, frame.extended, frame.dlc());
                if count >= 5 {
                    break;
                }
            }
            Ok(None) => {
                println!("End of stream");
                break;
            }
            Err(e) => {
                eprintln!("Stream error: {}", e);
                break;
            }
        }
    }
    println!("Streamed {} frames", count);
}