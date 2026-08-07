# Windows 오프라인 OCR 런타임

이 디렉터리는 Windows 번들 빌드 시 승인된 로컬 OCR 런타임을 넣는 위치다.
문서 내용은 외부 OCR 서비스로 전송하지 않는다.

빌드 전에 다음 파일을 기관 승인 절차와 SHA-256 기록으로 반입한다.

- `tesseract.exe`
- `pdftoppm.exe`
- `tessdata/kor.traineddata`
- `tessdata/eng.traineddata`

현재 저장소에는 실행 파일과 언어 데이터가 포함되어 있지 않다. 파일이 없으면
스캔 PDF는 `OCR_REQUIRED`로 남는다. 번들 런처는 이 디렉터리의 파일을 발견할 때만
Windows에서 OCR을 자동 활성화한다.
