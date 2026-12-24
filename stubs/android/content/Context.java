package android.content;

public abstract class Context {
    public abstract ClassLoader getClassLoader();
    public abstract SharedPreferences getSharedPreferences(String name, int mode);
    public abstract android.content.pm.ApplicationInfo getApplicationInfo();
}
