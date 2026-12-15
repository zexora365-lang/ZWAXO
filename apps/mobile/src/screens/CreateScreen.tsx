
import {
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';

import { AnimatedGlassSurface } from '../components/glass';
import ScreenContainer from './ScreenContainer';
import ScreenHeader from '../components/ScreenHeader';
import { darkTheme, spacing } from '../design-system';

const creationTypes = [
  {
    title: 'Create a post',
    description: 'Share your thoughts, updates and ideas.',
    symbol: '✦',
  },
  {
    title: 'Share a photo',
    description: 'Capture a moment and tell its story.',
    symbol: '▧',
  },
  {
    title: 'Create a video',
    description: 'Bring your stories and creativity to life.',
    symbol: '▷',
  },
  {
    title: 'Start a project',
    description: 'Turn an idea into something meaningful.',
    symbol: '◇',
  },
  {
    title: 'Share knowledge',
    description: 'Teach, explain and help others grow.',
    symbol: '◎',
  },
  {
    title: 'Create an opportunity',
    description: 'Invite others to collaborate and build.',
    symbol: '↗',
  },
];

export default function CreateScreen() {
  return (
    <ScreenContainer>
      <ScrollView
        showsVerticalScrollIndicator={false}
        contentContainerStyle={styles.content}
      >
        <ScreenHeader
          title="Create"
          subtitle="Your ideas deserve a world."
        />

        <Text style={styles.headline}>Make something meaningful.</Text>

        <Text style={styles.description}>
          Express yourself, share your knowledge, build projects and
          bring new possibilities to life.
        </Text>

        <AnimatedGlassSurface theme={darkTheme} style={styles.featured}>
          <Text style={styles.featuredEyebrow}>YOUR CREATIVE SPACE</Text>
          <Text style={styles.featuredTitle}>
            Every great thing starts with an idea.
          </Text>
          <Text style={styles.featuredDescription}>
            Choose how you want to express yours.
          </Text>
        </AnimatedGlassSurface>

        <Text style={styles.sectionTitle}>Start creating</Text>

        <View style={styles.list}>
          {creationTypes.map((item) => (
            <AnimatedGlassSurface
              key={item.title}
              theme={darkTheme}
              style={styles.creationCard}
            >
              <View style={styles.iconContainer}>
                <Text style={styles.icon}>{item.symbol}</Text>
              </View>

              <View style={styles.details}>
                <Text style={styles.title}>{item.title}</Text>
                <Text style={styles.cardDescription}>
                  {item.description}
                </Text>
              </View>

              <Text style={styles.arrow}>›</Text>
            </AnimatedGlassSurface>
          ))}
        </View>

        <Text style={styles.notice}>
          Creation options are currently visual previews. Publishing,
          media uploads and project creation will be implemented later.
        </Text>
      </ScrollView>
    </ScreenContainer>
  );
}

const styles = StyleSheet.create({
  content: {
    padding: spacing.base,
    paddingTop: 16,
    paddingBottom: 36,
  },
  headline: {
    color: '#F7F8FF',
    fontSize: 27,
    lineHeight: 34,
    fontWeight: '800',
    marginTop: 24,
  },
  description: {
    color: '#A6ADC7',
    fontSize: 14,
    lineHeight: 22,
    marginTop: 10,
  },
  featured: {
    padding: 20,
    marginTop: 25,
    marginBottom: 29,
  },
  featuredEyebrow: {
    color: '#49C9F3',
    fontSize: 10,
    fontWeight: '800',
    letterSpacing: 1.6,
  },
  featuredTitle: {
    color: '#F7F8FF',
    fontSize: 21,
    lineHeight: 29,
    fontWeight: '800',
    marginTop: 15,
  },
  featuredDescription: {
    color: '#A6ADC7',
    fontSize: 12,
    marginTop: 9,
  },
  sectionTitle: {
    color: '#F7F8FF',
    fontSize: 19,
    fontWeight: '800',
    marginBottom: 15,
  },
  list: {
    gap: 12,
  },
  creationCard: {
    minHeight: 82,
    padding: 14,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 13,
  },
  iconContainer: {
    width: 43,
    height: 43,
    borderRadius: 14,
    backgroundColor: 'rgba(169,149,255,0.17)',
    alignItems: 'center',
    justifyContent: 'center',
  },
  icon: {
    color: '#C8BBFF',
    fontSize: 22,
    fontWeight: '700',
  },
  details: {
    flex: 1,
    gap: 5,
  },
  title: {
    color: '#F7F8FF',
    fontSize: 14,
    fontWeight: '700',
  },
  cardDescription: {
    color: '#929AB8',
    fontSize: 11,
    lineHeight: 16,
  },
  arrow: {
    color: '#A995FF',
    fontSize: 25,
  },
  notice: {
    color: '#747D9C',
    fontSize: 11,
    lineHeight: 18,
    marginTop: 22,
  },
});
