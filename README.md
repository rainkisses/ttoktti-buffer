# 똑띠 (ttoktti-buffer)

크레딧이 막혔을 때 생각난 말을 푸시푸시 남겨 두면, 똑띠가 새벽에 자동으로 가져가는 **개인 채팅 버퍼** PWA입니다.

- 배포: `https://rainkisses.github.io/ttoktti-buffer/`
- 별도 저장소(`rainkisses/ttoktti-buffer`)로 분리해 `브릿지`와 PWA 설치 영역이 겹치지 않습니다. (`manifest`의 `id`·`start_url`·`scope` 모두 `/ttoktti-buffer/` 절대경로)
- 첫 접속은 전용 링크(`…/#key=<전용 키>`)로 한 번만 열면 키가 이 기기에 저장되고, 이후에는 홈 화면의 **똑띠** 아이콘만 눌러도 자동으로 연결됩니다. 키는 주소의 `#` 뒤에만 있어 서버로 전송되지 않으며, 열자마자 주소창에서 지워집니다.
- 보내는 즉시 이 기기에서 **AES-GCM-256**으로 암호화되어 저장됩니다. 서버(Supabase)에는 암호문만 남고, 전용 키 없이는 아무도 풀 수 없습니다.
- 말풍선 상태: `전송 중…` → `저장됨 · 자동 수거 대기` → `✓ 수거됨`. 오프라인이면 `오프라인 대기`로 두었다가 연결되면 자동으로 보냅니다.
- 저장 실패에는 원인 코드가 붙습니다(`STORAGE_400`, `DB_500`, `TIMEOUT`, `MISSING_BLOB` 등). 일시 오류(`TIMEOUT`, `NETWORK`, `STORAGE_5xx`, `DB_5xx`, `STORAGE_429` 등)는 3초 → 10초 → 30초 백오프로 최대 3회 자동 재시도하고 `재시도 대기 중 (1/3)…`처럼 표시합니다. `400/401/403/413`·`MISSING_BLOB` 같은 영구 오류는 즉시 멈추며, 첨부를 잃은 말풍선은 `사진 다시 선택`으로 같은 말풍선에 파일을 다시 붙여 보냅니다.
- 전송 요청에는 25초 타임아웃이 걸려 있고, 대기 중인 첨부는 IndexedDB와 메모리(`memBlobs`)에 함께 보관해 저장이 끝난 뒤에만 정리합니다. Storage 업로드가 끝난 첨부는 재시도 때 다시 올리지 않고 DB 기록만 다시 시도합니다.
- 사진·파일 첨부(최대 50MB, 파일명·형식·크기도 암호문 안에 저장), 이미지 미리보기·원본 저장, 말풍선별 `복사`·`삭제`(서버의 첨부 파일까지 함께 삭제), 상단 `전체 복사`.
- 앱 아이콘·테마: 회색 노트북 뒤로 눈만 내밀고 일하는 초록색 `ㄹ` 모양 똑띠 캐릭터(실제 똑띠 아바타 사진 기반). 라이트/다크 모드 지원.

## 파일

| 파일 | 설명 |
| --- | --- |
| `index.html` | 앱 화면 |
| `style.css` | 테마·스타일 (한글 `word-break: keep-all`) |
| `app.js` | 암호화·저장·동기화·UI 로직 |
| `manifest.webmanifest` | PWA 매니페스트 (`/ttoktti-buffer/` 절대경로) |
| `sw.js` | 서비스 워커 (`ttoktti-buffer-v2.2`, network-first, `ttoktti-buffer-*` 캐시만 정리) |
| `icons/` | 앱 아이콘 (192, 512, maskable-512, apple-touch-icon, favicon-32) + 화면용 `avatar.png` |

## 데이터

기존 개인 메신저(`브릿지`)가 쓰는 Supabase의 `bridge_messages` 테이블과 `bridge-files` 버킷을 그대로 쓰되, 똑띠 전용 채널(`room_hash = SHA-256("ttoktti-buffer-v2:" + secret)`)로 완전히 분리되어 있습니다. 전용 키는 이 저장소에 들어 있지 않습니다.
