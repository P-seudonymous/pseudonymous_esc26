const uint8_t  GLITCH_PIN = 4;     // -> SCL via 100R
const uint8_t  LED_PIN    = 13;
const uint16_t HOLD_MS    = 120;

inline void release() { pinMode(GLITCH_PIN, INPUT); }
inline void pullLow() { pinMode(GLITCH_PIN, OUTPUT); digitalWrite(GLITCH_PIN, LOW); }

void setup() {
  release();
  pinMode(LED_PIN, OUTPUT); digitalWrite(LED_PIN, LOW);
  Serial.begin(115200);
}

void loop() {
  if (Serial.available()) {
    if (Serial.read() == 'G') {
      digitalWrite(LED_PIN, HIGH);
      pullLow();
      delay(HOLD_MS);
      release();
      digitalWrite(LED_PIN, LOW);
      Serial.write('k');
    }
  }
}

