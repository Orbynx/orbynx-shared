# The Protobuf Lite runtime finds the fields of generated messages by name.
-keepclassmembers class * extends com.google.protobuf.GeneratedMessageLite { <fields>; }
