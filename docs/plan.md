# **FolderGuard 개발 로드맵**

**Windows / C++20 / Qt 6 / WinFsp / libsodium**

개발 방향은 앞서 정한 개별 암호화 파일 방식(A)을 기준으로 잡을게.

전체 목표는 다음과 같아.

> 사용자가 비밀번호로 Vault를 생성하고, 잠금을 해제하면 Windows 가상 드라이브로 마운트되어 일반 파일시스템처럼 사용할 수 있는 프로그램.

처음부터 완성형을 만들기보다는 **암호화 엔진 → 저장소 → 가상 파일시스템 → GUI → 보안 강화** 순서로 진행하는 게 좋아.

# **전체 개발 계획**

# **10**

개발 단계

# **약 8\~12주**

예상 개발 기간 · 학습 병행 기준

최종 완성 목표

- GUI 기반 Vault 생성 및 관리
- AES 계열에 준하는 현대적 AEAD 암호화 (XChaCha20-Poly1305)
- Windows 가상 드라이브 마운트
- 파일 읽기 / 쓰기 / 삭제
- 비밀번호 변경 및 데이터 백업
- 비정상 종료 및 오류 복구

## **전체 로드맵**

1. **Phase 0. 개발 환경 구축**

   1\~2일

   C++20, CMake, Qt, libsodium, WinFsp 개발 환경 구성.
2. **Phase 1. Cryptography Engine**

   4\~6일

   Argon2id, Master Key, 파일 암호화 및 복호화 구현.
3. **Phase 2. Vault Core**

   4\~5일

   Vault 생성, 초기화, 인증, 비밀번호 변경 구현.
4. **Phase 3. Storage Engine**

   5\~7일

   파일 저장 구조, 메타데이터, 파일 CRUD, 복구 기능 구현.
5. **Phase 4. Virtual Filesystem**

   핵심 단계 · 7\~10일

   WinFsp 연동 및 가상 드라이브 구현.
6. **Phase 5. Filesystem Integration**

   4\~6일

   탐색기에서 파일 생성, 수정, 복사, 삭제 및 동시 접근 처리.
7. **Phase 6. GUI Development**

   5\~7일

   Qt 6 / QML 기반 사용자 인터페이스 구현.
8. **Phase 7. Security Hardening**

   보안 검증

   메모리 키 관리, 인증 보호, 잠금 및 예외 상황 처리.
9. **Phase 8. Backup & Recovery**

   3\~4일

   Vault 백업, 복원, 데이터 무결성 검증.
10. **Phase 9. Release & Testing**

    3\~5일

    통합 테스트, 설치 프로그램, 배포 및 문서화.

# **Phase 0. 개발 환경 구축**

목표: 개발 환경 완성

**예상 기간: 1\~2일**

### **0-1. 기술 환경**

| 구성         | 선택         |
| ---------- | ---------- |
| OS         | Windows 11 |
| Compiler   | MSVC 2022  |
| C++        | C++20      |
| Build      | CMake      |
| GUI        | Qt 6       |
| Crypto     | libsodium  |
| Filesystem | WinFsp     |
| DB         | SQLite     |
| Logging    | spdlog     |
| Test       | GoogleTest |

Qt와 WinFsp는 각각 공식 SDK 및 개발 패키지를 설치하고, CMake에서 의존성을 찾을 수 있도록 설정해.

### **0-2. 프로젝트 디렉터리**

```
FolderGuard/
├── CMakeLists.txt
├── src/
│   ├── main.cpp
│   ├── crypto/
│   ├── vault/
│   ├── storage/
│   ├── filesystem/
│   ├── auth/
│   └── logging/
├── include/
├── ui/
├── tests/
└── docs/
```

### **0-3. 완료 조건**

- C++20 프로젝트 빌드 성공
- libsodium 초기화 성공
- SQLite 연결 성공
- WinFsp API 사용 가능한지 확인
- GoogleTest 실행 성공

**산출물:** 기본 프로젝트 및 의존성 설정

# **Phase 1. Cryptography Engine**

목표: 파일 암호화 및 복호화

**예상 기간: 4\~6일**

이 단계에서는 GUI나 가상 드라이브를 구현하지 않아.

암호화 기능만 독립적으로 구현하는 거야.

### **1-1. 구현 기능**

| 기능                | 설명             |
| ----------------- | -------------- |
| generateMasterKey | Master Key 생성  |
| deriveKey         | Argon2id 키 파생  |
| encryptMasterKey  | Master Key 암호화 |
| decryptMasterKey  | Master Key 복호화 |
| encryptFile       | 파일 암호화         |
| decryptFile       | 파일 복호화         |
| verifyIntegrity   | 인증 태그 검증       |

### **1-2. 암호화 구조**

\#chatgpt-mermaid-\_r_3ur\_{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;font-size:16px;fill:rgb(237, 237, 237);}@keyframes edge-animation-frame{from{stroke-dashoffset:0;}}@keyframes dash{to{stroke-dashoffset:0;}}#chatgpt-mermaid-\_r_3ur\_ .edge-animation-slow{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 50s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_3ur\_ .edge-animation-fast{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 20s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_3ur\_ .error-icon{fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_3ur\_ .error-text{fill:rgb(237, 237, 237);stroke:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ .edge-thickness-normal{stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ .edge-thickness-thick{stroke-width:3.5px;}#chatgpt-mermaid-\_r_3ur\_ .edge-pattern-solid{stroke-dasharray:0;}#chatgpt-mermaid-\_r_3ur\_ .edge-thickness-invisible{stroke-width:0;fill:none;}#chatgpt-mermaid-\_r_3ur\_ .edge-pattern-dashed{stroke-dasharray:3;}#chatgpt-mermaid-\_r_3ur\_ .edge-pattern-dotted{stroke-dasharray:2;}#chatgpt-mermaid-\_r_3ur\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_3ur\_ .marker.cross{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_3ur\_ svg{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;font-size:16px;}#chatgpt-mermaid-\_r_3ur\_ p{margin:0;}#chatgpt-mermaid-\_r_3ur\_ .label{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ .cluster-label text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ .cluster-label span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ .cluster-label span p{background-color:transparent;}#chatgpt-mermaid-\_r_3ur\_ .label text,#chatgpt-mermaid-\_r_3ur\_ span{fill:rgb(237, 237, 237);color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ .node rect,#chatgpt-mermaid-\_r_3ur\_ .node circle,#chatgpt-mermaid-\_r_3ur\_ .node ellipse,#chatgpt-mermaid-\_r_3ur\_ .node polygon,#chatgpt-mermaid-\_r_3ur\_ .node path{fill:rgb(9, 23, 44);stroke:rgb(31, 78, 148);stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ .rough-node .label text,#chatgpt-mermaid-\_r_3ur\_ .node .label text,#chatgpt-mermaid-\_r_3ur\_ .image-shape .label,#chatgpt-mermaid-\_r_3ur\_ .icon-shape .label{text-anchor:middle;}#chatgpt-mermaid-\_r_3ur\_ .node .katex path{fill:#000;stroke:#000;stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ .rough-node .label,#chatgpt-mermaid-\_r_3ur\_ .node .label,#chatgpt-mermaid-\_r_3ur\_ .image-shape .label,#chatgpt-mermaid-\_r_3ur\_ .icon-shape .label{text-align:center;}#chatgpt-mermaid-\_r_3ur\_ .node.clickable{cursor:pointer;}#chatgpt-mermaid-\_r_3ur\_ .root .anchor path{fill:rgb(175, 175, 175)!important;stroke-width:0;stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_3ur\_ .arrowheadPath{fill:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_3ur\_ .edgePath .path{stroke:rgb(175, 175, 175);stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ .flowchart-link{stroke:rgb(175, 175, 175);fill:none;}#chatgpt-mermaid-\_r_3ur\_ .edgeLabel{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_3ur\_ .edgeLabel p{background-color:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_3ur\_ .edgeLabel rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_3ur\_ .labelBkg{background-color:rgba(0, 0, 0, 0.5);}#chatgpt-mermaid-\_r_3ur\_ .cluster rect{fill:rgb(48, 48, 48);stroke:rgba(255, 255, 255, 0.15);stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ .cluster text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ .cluster span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ div.mermaidTooltip{position:absolute;text-align:center;max-width:200px;padding:2px;font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;font-size:12px;background:rgb(48, 48, 48);border:1px solid rgba(255, 255, 255, 0.15);border-radius:2px;pointer-events:none;z-index:100;}#chatgpt-mermaid-\_r_3ur\_ .flowchartTitleText{text-anchor:middle;font-size:18px;fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_3ur\_ rect.text{fill:none;stroke-width:0;}#chatgpt-mermaid-\_r_3ur\_ .icon-shape,#chatgpt-mermaid-\_r_3ur\_ .image-shape{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_3ur\_ .icon-shape p,#chatgpt-mermaid-\_r_3ur\_ .image-shape p{background-color:rgb(0, 0, 0);padding:2px;}#chatgpt-mermaid-\_r_3ur\_ .icon-shape .label rect,#chatgpt-mermaid-\_r_3ur\_ .image-shape .label rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_3ur\_ .label-icon{display:inline-block;height:1em;overflow:visible;vertical-align:-0.125em;}#chatgpt-mermaid-\_r_3ur\_ .node .label-icon path{fill:currentColor;stroke:revert;stroke-width:revert;}#chatgpt-mermaid-\_r_3ur\_ .node .neo-node{stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].node rect,#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].cluster rect,#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].node polygon{stroke:url(#chatgpt-mermaid-\_r_3ur\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].swimlane.cluster rect{filter:none;}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].node path{stroke:url(#chatgpt-mermaid-\_r_3ur\_-gradient);stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].node .outer-path{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].node .neo-line path{stroke:rgb(31, 78, 148);filter:none;}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].node circle{stroke:url(#chatgpt-mermaid-\_r_3ur\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].node circle .state-start{fill:#000000;}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].icon-shape .icon{fill:url(#chatgpt-mermaid-\_r_3ur\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_3ur\_ [data-look="neo"].icon-shape .icon-neo path{stroke:url(#chatgpt-mermaid-\_r_3ur\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_3ur\_ .node text{font-size:14px;font-weight:600;letter-spacing:normal;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_3ur\_ .edgeLabels text{font-size:13px;font-weight:600;letter-spacing:-0.08px;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_3ur\_ .node tspan[font-weight="normal"],#chatgpt-mermaid-\_r_3ur\_ .edgeLabels tspan[font-weight="normal"]{font-weight:600;}#chatgpt-mermaid-\_r_3ur\_ .edgeLabel .label rect{opacity:1;rx:13px;ry:13px;fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ .node rect,#chatgpt-mermaid-\_r_3ur\_ .node circle,#chatgpt-mermaid-\_r_3ur\_ .node ellipse,#chatgpt-mermaid-\_r_3ur\_ .node polygon,#chatgpt-mermaid-\_r_3ur\_ .node path{fill:rgb(0, 40, 77);stroke:rgba(255, 255, 255, 0.1);stroke-width:1px;}#chatgpt-mermaid-\_r_3ur\_ .node rect{rx:16px;ry:16px;}#chatgpt-mermaid-\_r_3ur\_ .mermaid-decision .label-container{fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-dasharray:2px,2px;}#chatgpt-mermaid-\_r_3ur\_ .edgePaths .flowchart-link{stroke:rgb(175, 175, 175);stroke-width:1px;stroke-linecap:round;stroke-linejoin:round;}#chatgpt-mermaid-\_r_3ur\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_3ur\_ :root{--mermaid-font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;}PasswordRandom SaltArgon2idKEKRandom Master KeyEncrypted Master KeyPlaintext FileXChaCha20-Poly1305Encrypted File

### **1-3. 개발 작업**

1. libsodium 초기화
2. Salt 및 Master Key 생성
3. Argon2id 키 파생
4. Master Key 암호화 및 복호화
5. Secretstream 기반 파일 암호화
6. 잘못된 키로 복호화 시 실패 처리
7. 파일 손상 및 변조 테스트

### **1-4. 테스트**

```
input.txt
    |
    v
encryptFile()
    |
    v
input.enc
    |
    v
decryptFile()
    |
    v
output.txt
    |
    v
Compare(input.txt, output.txt)
```

완료 조건:

- 정상 암호화 및 복호화
- 잘못된 비밀번호 거부
- 파일 변조 감지
- 대용량 파일 청크 처리
- 메모리 사용량이 파일 크기에 비례해 증가하지 않음

**산출물:** 독립적으로 동작하는 암호화 라이브러리

# **Phase 2. Vault Core**

목표: Vault 생성 및 인증

**예상 기간: 4\~5일**

이제 암호화 엔진을 이용해서 Vault 자체를 관리하는 기능을 개발해.

### **2-1. Vault 생성**

사용자가 다음과 같이 입력한다고 가정하자.

```
Vault Name: Personal
Path: D:\FolderGuard\Personal
Password: ********
```

프로그램이 다음 작업을 수행해.

1. Vault 디렉터리 생성
2. Salt 생성
3. Master Key 생성
4. Argon2id를 통한 KEK 생성
5. Master Key 암호화
6. Vault Header 저장

### **2-2. Vault 상태 관리**

상태를 명확하게 정의하자.

## **Vault State Machine**

**UNINITIALIZED**

아직 생성되지 않은 Vault

**LOCKED**

암호화 상태, 키 없음

**AUTHENTICATING**

비밀번호 검증

**UNLOCKED**

Master Key 메모리 보관

**LOCKING**

마운트 해제 및 키 제거

**LOCKED**

인증 실패는 `AUTHENTICATING → LOCKED`로 돌아가도록 처리해.

### **2-3. 클래스 설계**

```
class VaultManager {
public:
    bool createVault(
        const std::string& path,
        const std::string& password
    );

    bool unlockVault(
        const std::string& password
    );

    bool lockVault();

    bool changePassword(
        const std::string& oldPassword,
        const std::string& newPassword
    );
};
```

### **2-4. 완료 조건**

- Vault 생성
- Vault Header 생성
- 정상 비밀번호 인증
- 잘못된 비밀번호 차단
- 비밀번호 변경
- Vault 상태 전이 관리

**산출물:** GUI 없이 사용할 수 있는 Vault 관리 라이브러리

# **Phase 3. Storage Engine**

목표: 파일 저장소 구현

**예상 기간: 5\~7일**

이 단계부터 본격적인 파일시스템 구조를 만들게 돼.

### **3-1. 저장 구조**

```
Personal/
├── vault.header
├── metadata.enc
├── objects/
│   ├── 001.enc
│   ├── 002.enc
│   └── 003.enc
└── journal/
```

### **3-2. 메타데이터 구조**

SQLite를 이용해서 파일 정보를 관리하는 걸 추천해.

단, 데이터베이스 파일 자체를 평문으로 노출하면 파일 이름이나 디렉터리 구조가 유출될 수 있으니, 메타데이터는 암호화해서 저장하고 메모리에서만 SQLite에 전달하는 구조로 설계하자.

예시:

```
CREATE TABLE files (
    id TEXT PRIMARY KEY,
    parent_id TEXT,
    name TEXT NOT NULL,
    object_id TEXT NOT NULL,
    size INTEGER,
    created_at INTEGER,
    modified_at INTEGER
);
```

이 스키마는 암호화된 메타데이터를 복호화한 후 메모리에서 사용하는 논리적 스키마야.

### **3-3. 구현 기능**

- 파일 생성
- 파일 읽기
- 파일 쓰기
- 파일 삭제
- 디렉터리 생성
- 디렉터리 삭제
- 디렉터리 조회
- 파일 이름 변경
- 파일 이동

### **3-4. 중요한 설계**

파일을 수정할 때 기존 암호화 파일을 바로 덮어쓰지 않는 게 좋아.

```
1. 새 임시 객체 생성
2. 새 데이터 암호화
3. 암호화 데이터 검증
4. 임시 객체를 최종 객체로 교체
5. 메타데이터 트랜잭션 커밋
6. 기존 객체 제거
```

이렇게 해야 프로그램이 중간에 종료되어도 기존 파일이 손상될 가능성을 줄일 수 있어.

다만 파일 교체와 SQLite 커밋은 하나의 원자적 트랜잭션이 아니므로, Journal을 통해 재시작 시 복구할 수 있어야 해.

### **3-5. 완료 조건**

- 파일 CRUD
- 디렉터리 CRUD
- 파일 이름 암호화
- 메타데이터 암호화
- 파일 수정 및 교체
- 비정상 종료 복구

**산출물:** 독립적으로 동작하는 Vault Storage Engine

# **Phase 4. Virtual Filesystem**

핵심 개발 단계

**예상 기간: 7\~10일**

이 프로젝트에서 가장 중요한 단계야.

WinFsp를 이용해서 Vault를 Windows 가상 드라이브로 노출할 거야.

### **4-1. WinFsp 구조**

\#chatgpt-mermaid-\_r_40j\_{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;font-size:16px;fill:rgb(237, 237, 237);}@keyframes edge-animation-frame{from{stroke-dashoffset:0;}}@keyframes dash{to{stroke-dashoffset:0;}}#chatgpt-mermaid-\_r_40j\_ .edge-animation-slow{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 50s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_40j\_ .edge-animation-fast{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 20s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_40j\_ .error-icon{fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_40j\_ .error-text{fill:rgb(237, 237, 237);stroke:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ .edge-thickness-normal{stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ .edge-thickness-thick{stroke-width:3.5px;}#chatgpt-mermaid-\_r_40j\_ .edge-pattern-solid{stroke-dasharray:0;}#chatgpt-mermaid-\_r_40j\_ .edge-thickness-invisible{stroke-width:0;fill:none;}#chatgpt-mermaid-\_r_40j\_ .edge-pattern-dashed{stroke-dasharray:3;}#chatgpt-mermaid-\_r_40j\_ .edge-pattern-dotted{stroke-dasharray:2;}#chatgpt-mermaid-\_r_40j\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_40j\_ .marker.cross{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_40j\_ svg{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;font-size:16px;}#chatgpt-mermaid-\_r_40j\_ p{margin:0;}#chatgpt-mermaid-\_r_40j\_ .label{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ .cluster-label text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ .cluster-label span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ .cluster-label span p{background-color:transparent;}#chatgpt-mermaid-\_r_40j\_ .label text,#chatgpt-mermaid-\_r_40j\_ span{fill:rgb(237, 237, 237);color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ .node rect,#chatgpt-mermaid-\_r_40j\_ .node circle,#chatgpt-mermaid-\_r_40j\_ .node ellipse,#chatgpt-mermaid-\_r_40j\_ .node polygon,#chatgpt-mermaid-\_r_40j\_ .node path{fill:rgb(9, 23, 44);stroke:rgb(31, 78, 148);stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ .rough-node .label text,#chatgpt-mermaid-\_r_40j\_ .node .label text,#chatgpt-mermaid-\_r_40j\_ .image-shape .label,#chatgpt-mermaid-\_r_40j\_ .icon-shape .label{text-anchor:middle;}#chatgpt-mermaid-\_r_40j\_ .node .katex path{fill:#000;stroke:#000;stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ .rough-node .label,#chatgpt-mermaid-\_r_40j\_ .node .label,#chatgpt-mermaid-\_r_40j\_ .image-shape .label,#chatgpt-mermaid-\_r_40j\_ .icon-shape .label{text-align:center;}#chatgpt-mermaid-\_r_40j\_ .node.clickable{cursor:pointer;}#chatgpt-mermaid-\_r_40j\_ .root .anchor path{fill:rgb(175, 175, 175)!important;stroke-width:0;stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_40j\_ .arrowheadPath{fill:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_40j\_ .edgePath .path{stroke:rgb(175, 175, 175);stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ .flowchart-link{stroke:rgb(175, 175, 175);fill:none;}#chatgpt-mermaid-\_r_40j\_ .edgeLabel{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_40j\_ .edgeLabel p{background-color:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_40j\_ .edgeLabel rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_40j\_ .labelBkg{background-color:rgba(0, 0, 0, 0.5);}#chatgpt-mermaid-\_r_40j\_ .cluster rect{fill:rgb(48, 48, 48);stroke:rgba(255, 255, 255, 0.15);stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ .cluster text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ .cluster span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ div.mermaidTooltip{position:absolute;text-align:center;max-width:200px;padding:2px;font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;font-size:12px;background:rgb(48, 48, 48);border:1px solid rgba(255, 255, 255, 0.15);border-radius:2px;pointer-events:none;z-index:100;}#chatgpt-mermaid-\_r_40j\_ .flowchartTitleText{text-anchor:middle;font-size:18px;fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_40j\_ rect.text{fill:none;stroke-width:0;}#chatgpt-mermaid-\_r_40j\_ .icon-shape,#chatgpt-mermaid-\_r_40j\_ .image-shape{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_40j\_ .icon-shape p,#chatgpt-mermaid-\_r_40j\_ .image-shape p{background-color:rgb(0, 0, 0);padding:2px;}#chatgpt-mermaid-\_r_40j\_ .icon-shape .label rect,#chatgpt-mermaid-\_r_40j\_ .image-shape .label rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_40j\_ .label-icon{display:inline-block;height:1em;overflow:visible;vertical-align:-0.125em;}#chatgpt-mermaid-\_r_40j\_ .node .label-icon path{fill:currentColor;stroke:revert;stroke-width:revert;}#chatgpt-mermaid-\_r_40j\_ .node .neo-node{stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].node rect,#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].cluster rect,#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].node polygon{stroke:url(#chatgpt-mermaid-\_r_40j\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].swimlane.cluster rect{filter:none;}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].node path{stroke:url(#chatgpt-mermaid-\_r_40j\_-gradient);stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].node .outer-path{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].node .neo-line path{stroke:rgb(31, 78, 148);filter:none;}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].node circle{stroke:url(#chatgpt-mermaid-\_r_40j\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].node circle .state-start{fill:#000000;}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].icon-shape .icon{fill:url(#chatgpt-mermaid-\_r_40j\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_40j\_ [data-look="neo"].icon-shape .icon-neo path{stroke:url(#chatgpt-mermaid-\_r_40j\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_40j\_ .node text{font-size:14px;font-weight:600;letter-spacing:normal;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_40j\_ .edgeLabels text{font-size:13px;font-weight:600;letter-spacing:-0.08px;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_40j\_ .node tspan[font-weight="normal"],#chatgpt-mermaid-\_r_40j\_ .edgeLabels tspan[font-weight="normal"]{font-weight:600;}#chatgpt-mermaid-\_r_40j\_ .edgeLabel .label rect{opacity:1;rx:13px;ry:13px;fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ .node rect,#chatgpt-mermaid-\_r_40j\_ .node circle,#chatgpt-mermaid-\_r_40j\_ .node ellipse,#chatgpt-mermaid-\_r_40j\_ .node polygon,#chatgpt-mermaid-\_r_40j\_ .node path{fill:rgb(0, 40, 77);stroke:rgba(255, 255, 255, 0.1);stroke-width:1px;}#chatgpt-mermaid-\_r_40j\_ .node rect{rx:16px;ry:16px;}#chatgpt-mermaid-\_r_40j\_ .mermaid-decision .label-container{fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-dasharray:2px,2px;}#chatgpt-mermaid-\_r_40j\_ .edgePaths .flowchart-link{stroke:rgb(175, 175, 175);stroke-width:1px;stroke-linecap:round;stroke-linejoin:round;}#chatgpt-mermaid-\_r_40j\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_40j\_ :root{--mermaid-font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,Segoe UI,Helvetica,Apple Color Emoji,Arial,sans-serif,Segoe UI Emoji,Segoe UI Symbol;}Windows ApplicationsWindows ExplorerWindows I/O ManagerWinFspFolderGuard FileSystemVaultStorageCryptoEngine

### **4-2. 구현할 파일시스템 콜백**

| 기능                | 설명       |
| ----------------- | -------- |
| GetVolumeInfo     | 볼륨 정보    |
| GetVolumeSecurity | 보안 정보    |
| GetSecurityByName | 파일 보안 정보 |
| Open              | 파일 열기    |
| Create            | 파일 생성    |
| Read              | 파일 읽기    |
| Write             | 파일 쓰기    |
| Cleanup           | 파일 핸들 정리 |
| Close             | 파일 닫기    |
| Rename            | 파일 이름 변경 |
| Delete            | 파일 삭제    |
| ReadDirectory     | 디렉터리 조회  |

실제 WinFsp API의 콜백 시그니처와 동작 계약에 맞춰 구현해야 해.

### **4-3. 개발 순서**

1. WinFsp 샘플 프로젝트 실행
2. 빈 가상 드라이브 마운트
3. 파일 생성 및 삭제 구현
4. 디렉터리 조회 구현
5. VaultStorage 연결
6. 읽기 및 쓰기에 암복호화 적용
7. 마운트 및 언마운트 구현

### **4-4. 완료 조건**

- V: 드라이브 생성
- Windows 탐색기에서 접근
- 파일 생성 및 읽기
- 파일 수정 및 삭제
- 디렉터리 생성 및 조회
- 마운트 해제 후 Vault가 잠긴 상태로 유지

**산출물:** Windows 탐색기에서 사용할 수 있는 암호화 가상 드라이브

# **Phase 5. Filesystem Integration**

목표: 실제 Windows 사용 환경 대응

**예상 기간: 4\~6일**

단순 파일 생성과 읽기만 성공했다고 완성된 파일시스템은 아니야.

Windows 프로그램들은 파일을 사용하는 방식이 상당히 다양하거든.

### **테스트할 기능**

| 테스트   | 확인 사항         |
| ----- | ------------- |
| 파일 복사 | 대용량 파일 복사     |
| 파일 이동 | 같은 볼륨 및 다른 볼륨 |
| 파일 수정 | 기존 파일 덮어쓰기    |
| 동시 접근 | 여러 프로세스에서 읽기  |
| 파일 잠금 | 공유 모드 및 핸들 관리 |
| 파일 삭제 | 열린 파일의 삭제 처리  |
| 파일 탐색 | 대량 디렉터리 조회    |

### **특히 주의할 부분**

- 파일 핸들별 상태 관리
- 여러 파일의 동시 읽기 및 쓰기
- 캐싱 및 파일 크기 처리
- 공유 모드 및 파일 잠금
- Unicode 파일 이름
- Windows 탐색기 썸네일 및 미리보기

**완료 조건:** 탐색기에서 일반 드라이브처럼 기본적인 파일 작업이 안정적으로 작동해야 함.

# **Phase 6. GUI Development**

목표: 일반 사용자가 사용할 수 있는 앱

**예상 기간: 5\~7일**

이제 Qt 6 / QML을 연결하자.

### **6-1. 화면 구성**

[OXU Drive](https://images.openai.com/static-rsc-4/pLFBpPP0EzzsOcIVU7iJC-m5erzNF5rTCGDKx7xmIY6nlXjpIKKPN0sd_AiT_Ho4eeNZcaN6YeUONlhHnNxEbWTXb2PCjbMQhqscCvUTvLJfjyldc7mcLYXx2aTBbl3SKxxQ2f4K3UTd299dtL88OvWsqLqps_OR9gFy-RU9IcE?purpose=inline)

**Dashboard**

Vault 목록 및 상태

[Press Kit](https://images.openai.com/static-rsc-4/CWZ4QEU4fL0xKm6joVpSojgyI4x5v7ZNB7qDsrp0YwsUnpkYHRJ8QU7rae0-j41KfBQgc1JtGgLTWDRygzfWs3oE85ShAKJT1qupkGemXLM0abbAuDs6ktVslWQjC90hLnBDNcZgSJ0E75q_cjaywcQ_gnSSVmhv7JkcaDqcXuE?purpose=inline)

**Unlock**

비밀번호 인증

[Adding Vaults | Cryptomator Documentation](https://images.openai.com/static-rsc-4/h0e3r4KXpsRVIcoru2yhFIMio9Yrhc6RznFJOhg8GW31h3UwqrxKHP1Fe5JlbW6MXeZIuiRltQAACtLEgh9amQBvHxhymVrvv8wz1sWzWMgETh3dKc0V_eNv5k09YRDh58jmLRQPIRwqLDW9Bp4FsORJi7eVN60QNHCfqswcb94?purpose=inline)

**Create Vault**

새 Vault 생성

[Clouisle - Enterprise AI Platform V0.2.9 Public Beta | Clouisle](https://images.openai.com/static-rsc-4/mIgt2qT7a0DzW6sCEk7ldSl8IRiX1q3iMF_z0LDNriuXtthSxZ2KZoDNNXfLxD-91srhfuPxsyYzm4qQnmWoi3URvfNWCChytaa4Xar79oRvpYZRnUFAyuJxRnmX9wTgg8rXD6t8ATD2cXbXANfN-Wb4rLyv121zkyIvT-QxLs0?purpose=inline)

**Activity**

접근 기록

### **6-2. GUI 기능**

- Vault 생성
- Vault 삭제
- Vault 잠금 해제
- Vault 잠금
- 마운트 상태 표시
- 드라이브 문자 선택
- 비밀번호 변경
- 저장 공간 표시
- 로그 확인

### **6-3. GUI와 백엔드 연결**

Qt에서는 `Q_PROPERTY` 및 `Q_INVOKABLE`을 활용하면 돼.

```
class VaultViewModel : public QObject {
    Q_OBJECT

    Q_PROPERTY(
        bool mounted
        READ mounted
        NOTIFY mountedChanged
    )

public:
    Q_INVOKABLE void createVault();
    Q_INVOKABLE void unlockVault();
    Q_INVOKABLE void lockVault();
    Q_INVOKABLE void mountVault();
    Q_INVOKABLE void unmountVault();
};
```

실제 비밀번호는 QML 프로퍼티나 로그에 남기지 말고, 인증 요청이 끝난 뒤 메모리에서 제거하도록 해.

**완료 조건:** GUI에서 Vault 생성부터 마운트 해제까지 모든 기능 사용 가능.

# **Phase 7. Security Hardening**

보안 강화 단계

**예상 기간: 5\~7일**

실제 개인 데이터를 보관할 프로그램이므로 이 단계는 생략하지 않는 게 좋아.

| 항목             | 구현 내용           |
| -------------- | --------------- |
| Key Protection | 메모리 키 보호 및 제거   |
| Brute Force    | 인증 실패 지연        |
| Integrity      | 암호화 데이터 변조 검출   |
| Session        | 인증 세션 관리        |
| Lock           | 열린 파일 핸들 처리     |
| Crash          | 비정상 종료 시 복구     |
| Access         | Vault 접근 이벤트 기록 |

### **반드시 구현할 잠금 절차**

```
LOCK REQUEST
     |
     v
Reject New File Operations
     |
     v
Flush Pending Writes
     |
     v
Close Open Handles
     |
     v
Unmount Virtual Drive
     |
     v
Clear Master Key
     |
     v
LOCKED
```

중요한 점은 마운트 해제에 실패했는데 Master Key부터 지워버리면 안 된다는 거야.

안전하게 마운트 해제가 확인된 다음 키를 제거해야 해. 실패하면 잠금 실패 상태로 남기고 사용자에게 알려야 해.

또한 강제 종료, 시스템 종료, 프로세스 강제 종료 시에는 정상적인 잠금 절차가 실행되지 않을 수 있어. 따라서 프로그램 재실행 시에는 반드시 Vault가 잠긴 상태에서 시작해야 해.

# **Phase 8. Backup & Recovery**

목표: 데이터 유실 방지

**예상 기간: 3\~4일**

개인용 프로그램이므로 백업과 복원은 중요해.

### **구현 기능**

1. Vault 전체 백업
2. 백업 파일 무결성 확인
3. Vault 복원
4. 비밀번호 변경 후 복원 테스트
5. 손상된 객체 탐지

백업은 잠긴 상태에서 수행하거나, 마운트 중이라면 일관된 스냅샷을 보장하는 방식으로 구현하는 게 좋아.

### **추천 기능**

- 백업 경로 지정
- 자동 백업
- 백업 파일 검증
- 복구 가능한 파일 목록 조회
- 백업 버전 관리

# **Phase 9. Release & Testing**

**예상 기간: 3\~5일**

최종적으로 실제 Windows PC에서 설치하고 사용할 수 있도록 만들어.

### **통합 테스트 체크리스트**

**통합 테스트 진행률**

## **0%**

0 / 13 완료

Vault 생성 및 삭제

정상 비밀번호 인증

잘못된 비밀번호 차단

파일 암호화 및 복호화

파일 변조 감지

대용량 파일 복사

파일 이름 변경 및 이동

동시 파일 접근

마운트 및 언마운트

프로그램 강제 종료 후 재실행

비밀번호 변경

백업 및 복원

설치 및 제거 테스트

### **배포 구성**

```
FolderGuard/
├── FolderGuard.exe
├── Qt6Core.dll
├── Qt6Gui.dll
├── Qt6Qml.dll
├── libsodium.dll
├── WinFsp/
├── config/
└── installer/
```

실제 배포 시에는 Qt 배포 도구와 WinFsp 설치 패키지, 필요한 DLL 의존성을 확인해야 해.

## **11. Git 개발 관리 방식**

개발 단계마다 브랜치를 분리하면 좋아.

```
main
 ├── develop
 │    ├── feature/project-setup
 │    ├── feature/crypto-engine
 │    ├── feature/vault-core
 │    ├── feature/storage-engine
 │    ├── feature/winfsp-mount
 │    ├── feature/filesystem-integration
 │    ├── feature/qt-gui
 │    ├── feature/security-hardening
 │    ├── feature/backup-recovery
 │    └── feature/release
```

각 Phase가 완료되면 테스트를 통과한 뒤 develop에 병합하는 방식을 추천해.

## **12. 최종 일정표**

| 단계      | 예상 기간  | 주요 결과물             |
| ------- | ------ | ------------------ |
| Phase 0 | 1\~2일  | 개발 환경              |
| Phase 1 | 4\~6일  | Crypto Engine      |
| Phase 2 | 4\~5일  | Vault Core         |
| Phase 3 | 5\~7일  | Storage Engine     |
| Phase 4 | 7\~10일 | Virtual Filesystem |
| Phase 5 | 4\~6일  | FS Integration     |
| Phase 6 | 5\~7일  | Qt GUI             |
| Phase 7 | 5\~7일  | Security           |
| Phase 8 | 3\~4일  | Backup             |
| Phase 9 | 3\~5일  | Release            |

**최종 목표**

# **약 8\~12주**

일정은 하루 2\~4시간 정도 개발한다는 가정의 대략적인 추정치이며, WinFsp 디버깅 및 파일시스템 호환성 문제에 따라 늘어날 수 있음.

## **13. 지금 당장 시작할 작업**

내 추천은 첫 주에 GUI를 만들지 않는 거야.

다음 순서로 시작하면 돼.

| 순서 | 작업             | 완료 기준           |
| -- | -------------- | --------------- |
| 1  | CMake 프로젝트 생성  | 빌드 성공           |
| 2  | libsodium 연결   | 초기화 성공          |
| 3  | Argon2id 구현    | 동일 입력에서 키 파생 검증 |
| 4  | Master Key 생성  | 256-bit 키 생성    |
| 5  | Master Key 암호화 | 올바른 비밀번호로 복호화   |
| 6  | 파일 암호화         | 원본과 복호화 파일 일치   |

**첫 번째 Git 커밋은&#x20;**`chore: initialize FolderGuard project`**로 시작하면 좋겠어.**

그리고 프로젝트를 개발할 때 중요한 원칙 하나.

> 암호화 기능, Vault 관리 기능, 파일시스템 기능은 반드시 독립적으로 테스트한 다음 통합할 것.

이렇게 하면 나중에 WinFsp 부분에서 문제가 발생해도 암호화 엔진까지 다시 디버깅할 필요가 없어.