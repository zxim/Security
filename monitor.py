import time
import json
import psutil
import os
import subprocess
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- 설정 파일 로드 ---
CONFIG_FILE = "config.json"
try:
    with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
        config = json.load(f)
except (FileNotFoundError, json.JSONDecodeError, KeyError) as e:
    print(f"오류: 설정 파일 {CONFIG_FILE}을 불러올 수 없습니다. 오류: {e}")
    exit()

malicious_extension = config.get("malicious_extension", ".ryk")
monitoring_paths = config.get("monitoring_paths", [])
terminate_on_detect = config.get("action_on_detection", {}).get("terminate_process", True)
show_alert_on_detect = config.get("action_on_detection", {}).get("show_alert", True)

# --- Watchdog을 이용한 파일 시스템 감시 로직 ---
def terminate_process_by_file(file_path):
    """
    파일을 수정하는 프로세스를 찾아 종료하는 함수입니다.
    """
    for proc in psutil.process_iter(['pid', 'name', 'open_files']):
        try:
            open_files = proc.info['open_files'] or []
            for f in open_files:
                if f.path == file_path:
                    print(f"의심 프로세스 발견: PID={proc.info['pid']}, Name={proc.info['name']}")
                    if terminate_on_detect:
                        proc.terminate()
                        print(f"프로세스 {proc.info['name']} (PID: {proc.info['pid']}) 종료.")
                    if show_alert_on_detect:
                        subprocess.run(["mshta", f"javascript:alert('랜섬웨어 활동 탐지! 프로세스 {proc.info['name']}이(가) 종료되었습니다.');close()"], check=True)
                    return
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

class RansomwareDefender(FileSystemEventHandler):
    """
    파일 시스템 이벤트를 처리하고 랜섬웨어 행위를 탐지하는 핸들러입니다.
    """
    def on_modified(self, event):
        if event.is_directory:
            return
        
        file_path = event.src_path
        if file_path.endswith(malicious_extension):
            print(f"랜섬웨어 활동 탐지: {file_path} 파일이 암호화되었습니다.")
            terminate_process_by_file(file_path)

    def on_created(self, event):
        if not event.is_directory and event.src_path.endswith(malicious_extension):
            print(f"랜섬웨어 활동 탐지: {event.src_path} 파일이 암호화되었습니다.")
            terminate_process_by_file(event.src_path)
    
    def on_moved(self, event):
        if not event.is_directory and event.dest_path.endswith(malicious_extension):
            print(f"랜섬웨어 활동 탐지: {event.dest_path} 파일이 암호화되었습니다.")
            terminate_process_by_file(event.dest_path)


if __name__ == "__main__":
    # Watchdog 감시 시작
    event_handler = RansomwareDefender()
    observer = Observer()

    for path in monitoring_paths:
        try:
            absolute_path = os.path.abspath(path)
            observer.schedule(event_handler, absolute_path, recursive=True)
            print(f"감시 시작: {absolute_path}")
        except FileNotFoundError:
            print(f"오류: 경로를 찾을 수 없음 - {path}. 건너뜁니다.")

    observer.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("감시가 중지되었습니다.")
    finally:
        observer.join()